# @helixid/mcp-middleware

## 3.0.1

### Patch Changes

- Updated dependencies [056c5a4]
- Updated dependencies [48ffde2]
  - @helixid/sdk-js@4.0.0

## 3.0.0

### Major Changes

- 5b44103: Consent that starts at the service. `createServiceLoginConsent` (mcp-middleware) points the
  `needs_authorization` challenge at the service's own page; after the service logs its user in,
  `start(startId, userId)` creates the consent request at Helix for that user, signs a consent pass and answers
  the Helix page URL to redirect to. `kyaos.consent.signConsentPass` and `consentPageUrl` do the same steps on
  their own. Helix's consent page opens only with such a pass.

  **Breaking (mcp-middleware):** `createHelixConsent` and `ConsentUserUnknownError` are removed. A challenge can no
  longer send the user straight to Helix's consent page: Helix opens it only with the service's pass, so consent
  starts at the service. Use `createServiceLoginConsent`; `consentRetryAuthorizer` is unchanged.

  The agent side needs no new code: `callWithConsent` reads the challenge's `helixConsent` (the service's Helix
  and the start reference), accepts that Helix only when the service's DID document names it (a `HelixIdService`
  entry) or the DID is hosted there (`verifyServiceHelix`, reason `helix_url_mismatch`), and waits through Helix's
  `POST /v1/consent/challenges` (`findChallengeConsent`, `awaitChallengeConsent`), so a decline shows at once. It
  keeps each grant under the agent's own label for the person (`forUser`, the new name of `user`) and the service, in
  memory as a cache, and files it at Helix under that label (a hash salted with the agent's DID) when it picks it up:
  after a restart, with nothing cached, it reads the person's live grants back from Helix (`findFiledConsentGrants`)
  and uses one that covers the request, with no prompt. A grant filed under another label, or none, is never used. The service side sends
  the challenge's start reference with the consent request and asks Helix to reuse a live grant: after a restart
  the user is sent straight back, with no second Allow.

  **Breaking (sdk-js):** the agent's label for the person can no longer be left out once a service asks for user
  consent. `callWithConsent` (and `helixTransport`'s `user`) still needs none for calls the service accepts without
  consent; when the service answers with a consent challenge and no `forUser` (or `user`, kept as the same label) was
  given, it throws `ConsentFlowError` with reason `for_user_required` before verifying, asking Helix or showing
  anything. Before, a call without a label ran as the one user of a single-user agent. The new
  `findChallengeConsent`, `awaitChallengeConsent` and `findFiledConsentGrants` require `forUser` too (a required
  option in the types, and checked at run time).

### Patch Changes

- Updated dependencies [b37924e]
- Updated dependencies [5b44103]
  - @helixid/sdk-js@3.0.0

## 2.0.0

### Major Changes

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

- 04ab673: Every delegation link says who the chain acts on behalf of, and a service
  checks it.

  `@helixid/sdk-js`

  - **Two fields on a link.** `credentialSubject.onBehalfOf` is the DID that
    issued the first link of the chain; `credentialSubject.issuerType` is what
    the link's own issuer is, `user` or `agent`. The link schema knows both.
  - **`kyaos.buildDelegationHop(input, signer)` and `kyaos.firstLinkInput`.**
    An agent that starts a hand-off signs the first link itself, with its own
    Signer. Helix signs nothing.
  - **The verifier checks them.** `onBehalfOf` must be the first link's issuer
    on every link; only the first link may be a `user`'s. A first link that
    says `user` is refused when its issuer publishes an Entity Card. A first
    link that says `agent` is refused when that agent publishes no card, is
    revoked, or does not hold every scope the link hands on; the effective
    scopes are also limited to that agent's own. New reason codes:
    `link_origin_mismatch`, `starting_agent_unauthorized`.
    `ChainSummary` gains `onBehalfOf` and `startedBy`.
  - **`requireLinkOrigin` (verifier option, default false).** True refuses a
    link that names neither field.

  `@helixid/mcp-middleware`

  - **Breaking: `requireLinkOrigin` is on by default** in `createLocalVerifier`
    (and so in `helixMcpGate`). A chain whose links name neither field is
    refused with `link_origin_mismatch`. Pass `requireLinkOrigin: false` to
    read chains made before this version.

  Consent is one grant, and one call runs the loop.

  `@helixid/sdk-js`

  - **`kyaos.consent.callWithConsent(call, options)`.** One tool call on a
    user's behalf with the consent loop inside: it carries the grant it holds,
    checks the service's signature on a `needs_authorization` answer, reads a
    grant the user already gave back from Helix (after a restart nothing was
    kept in a file), or hands the app the link and waits for the user, then
    sends the call again. `waitForUser: false` returns
    `authorization_required` and the next call picks the grant up.
  - **`kyaos.consent.ConsentGrants`.** The grants an agent holds, in memory,
    per user and service.
  - **`kyaos.consent.findConsentGrants`.** `POST /v1/consent/grants`, signed by
    the agent (`CONSENT_LOOKUP_TYP`): the live grants a user gave it.
  - **Breaking: renewal is removed.** A grant is valid as long as the user
    chose on the consent page and is never renewed. Gone:
    `renewConsentHop`, `renewBefore`, `ConsentHopKeeper`,
    `CONSENT_RENEWAL_TYP`, `DEFAULT_RENEW_MARGIN_SECONDS`, the reasons
    `step_up_required`, `consent_window_ended`, `consent_withdrawn` and
    `consent_renewal_refused`, `hopLifetimeSeconds` on
    `createConsentRequest`, `windowUntil` on `ConsentResult` and
    `ApprovedConsent`, and `withdrawn` on `WithdrawnConsent`. `consentId` is
    the grant's id.
  - `verifyConsentHop` refuses a grant that says it acts for someone other
    than the user who signed it.

  `@helixid/mcp-middleware`

  - **Breaking: `hopLifetimeSeconds` is removed** from `createHelixConsent`.
    `windowSeconds` is the longest the user may allow; the user chooses that
    or less on the consent page. The order-management sample no longer reads
    `KYAOS_CONSENT_HOP_LIFETIME_SECONDS`.

  Hand-offs and grant listing.

  `@helixid/sdk-js`

  - **`kyaos.handOff(options)`.** An agent hands work to another agent and
    signs the link itself: it takes an entry on its own list (a request it
    signs, `STATUS_ENTRY_REQUEST_TYP`), signs the link (a hand-off of its own,
    or a link under a chain it holds, on behalf of whoever started it), signs
    its own list when it holds its own key, and hands Helix the copy
    (`LINK_COPY_REQUEST_TYP`). Returns the link and the chain to carry.
    `HandOffError` names the step Helix refused.
  - **`kyaos.consent.listConsentGrants(options)`.** An agent lists the grants
    given to it (all, at one service, or one user there); a service lists the
    grants one of its users gave at it.
  - `withdrawConsent` may be signed by the agent a grant was given to (the
    user said so in chat), as well as by the service.

  The delegation depth limit sits in the agent's base visas (Harish, 30 Nov).

  `@helixid/sdk-js`

  - The capability attestation schema gains an optional
    `credentialSubject.maxDelegationDepth` (0 to 5).
  - **The verifier checks it.** Every agent that signed a link (a link with
    `issuerType: agent`) must allow the links below it: the smallest
    `maxDelegationDepth` among its verified base visas. An agent whose limit
    cannot be read is refused. New reason codes `delegation_depth_exceeded`
    and `delegation_depth_unknown`. `checkCapabilities` reports
    `maxDelegationDepth`.
  - **`handOff` checks it first**, from the cards of the agent and of every
    agent that signed a link of the chain it passes on, and signs nothing that
    would go too deep (`HandOffError` step `depth`). `cardDepthLimit` reads a
    card's limit. `checkDepth: false` leaves the check to the service.

  The signing transport (item 11).

  `@helixid/sdk-js`

  - **`helixTransport(url, options)`** for the official MCP client
    (`client.connect(helixTransport(url))`). It signs every tool call with the
    agent's key from the environment (`HELIX_AGENT_DID` with
    `HELIX_SIGNING_KEY` or `HELIX_API_KEY`). It reads the service DID from
    `/.well-known/mcp` and checks the service's signed answers when the service
    says it signs them. Consent runs inside: the call returns a tool result with
    the link, and the next call carries the grant. It speaks MCP's Streamable
    HTTP (JSON or event-stream answers, the session id carried).

  `@helixid/mcp-middleware`

  - **The gate serves `/.well-known/mcp`** at the origin of `resource` whenever
    it knows its DID: the DID, the MCP endpoint, and whether it signs its
    answers (`capabilities.proofs`, from the KYA-OS layer). `wellKnown: false`
    turns it off; an object sets the document's other members.
    `gate.wellKnown` is the document.

  No agent identity credential (Harish, 30 Nov).

  `@helixid/sdk-js`

  - **Breaking: `CredentialStore` names its agent instead of holding an
    identity credential.** Its data is `{ agentDid, attestations, hops }`;
    `fromOnboarding({ agentDid, attestations })` takes what `POST /v1/agents`
    answers now; `presentChain()` returns `{ hops }`; `identity` and
    `setIdentity` are gone, and `add` refuses an identity credential.
  - `signAttestations` takes `maxDelegationDepth`, written into each base visa.

### Patch Changes

- Updated dependencies [e9070d4]
- Updated dependencies [04ab673]
  - @helixid/sdk-js@2.0.0

## 1.0.0

### Major Changes

- 8d0823d: KYA-OS story C-C: every request proof is verified in the SPEC-ENTITY-CARD §11.2 order (`verifyRequestProof`), the legacy `org.kya-os/proof@1` key and `prf` accepted, the canonical key winning. A bearer token sent with a proof is its sender constraint: its `cnf.jkt` (`AuthResult.cnfJkt`, read from JWT and introspection claims) fuses with the proof's for L3; without it the proof is L3-minus. A chain without a proof is verified in full at most at L2. New `minimumLevel` (default `L3`), `tools[name].minimumLevel` and `l3MinusSatisfiesL3` (default `true`): a call below a tool's minimum, checked after the scopes, is a `LevelError` (`PROOF_LEVEL_INSUFFICIENT`, 401 `insufficient_user_authentication`) with `derivedLevel` and `requiredLevel`. Audit events and verification reports record the level, `fresh`, `proofAssurance`, L3-minus and `cnf` diagnostics; in A-1's typed events they are the `proof.verified` verification code (`KYAOS_PROOF_L3_MINUS`, `_CACHED`, `_CNF_UNFUSED`), and a level refusal is `authorization.denied` with reason `proof_level_insufficient`.
- 7a0f7b0: KYA-OS story F-2: every tool call is verified in-process by `createLocalVerifier()` (option `verifier`), from the request proof at `_meta["org.kya-os/request-proof"]` and the chain at `_meta["org.kya-os/delegation-chain"]`, with the Helix API never asked. The Helix VP is retired with no backward compatibility: `Authorization: HelixVP`, `X-Helix-VP`, `_meta["x-helix-vp"]`, the `client` option and `attachHelixVP()` are gone; refusals are `ProofError` (`PROOF_MISSING`, `PROOF_INVALID` with the verifier's `reasons`). `reportVerification` is the hook story A-1 connects; until then each verification is logged once as unrecorded.

### Minor Changes

- 65727f7: KYA-OS story C-E: `RedisRotationSequenceStore` keeps the last-seen DID document `rotationSequence` per DID in the shared Redis (an atomic raise-to-max), and `createLocalVerifier({ rotationSequenceStore })` uses it, so every instance refuses the same stale document. The order-management sample shares it whenever `KYAOS_REDIS_URL` is set.
- 1068d5d: Registry v3: `kyaos.registry.createRegistryClient` for the Helix agent registry ("Make discoverable", signed registration and withdrawal); discoverable never gates access. Own authority: an agent with no delegation chain may act on the capabilities Helix attested on its card, within the scopes the service offers. `createLocalVerifier` now allows it by default (`allowOwnAuthority: false` opts out); a tool that needs the user's consent sets `requireDelegation`. The verifier's new `ownAuthorityCatalog` keeps calls with a chain unchanged. MCP gate: every method is gated (except `initialize`, `notifications/initialized`, `tools/list`), resource and prompt scopes, unidentified refusals audited; `helixMcpGate` wraps a server in one line.
- 1b596b1: KYA-OS discovery (story L1-D): `createWellKnownMcp()` builds the `/.well-known/mcp` document from config (serverDid, publicOrigin, the L2-A description for proofs, handshake and skew, capability flags, statusListCredential, advisory DID methods and proof algorithms), validates it against the vendored `well-known-mcpi.json` schema at startup and serves it (`handle()` for node:http, `respond()` elsewhere); `enabled: false` answers 404. `docs/well-known.md` covers routing the origin-root path to the middleware behind nginx, an ALB or API Gateway and the `publicOrigin` rule.
- f22cd08: KYA-OS story L2-A: `createKyaOs()` adds the `_kyaos_handshake` tool, sessions (`kyaos_<uuid-v4>`, idle TTL), a replay store (`MemoryNonceStore`, `RedisNonceStore`, `DynamoNonceStore`) and a server-signed detached proof on every tool call outcome at `_meta["org.kya-os/response-proof"]`. `helixidMCPMiddleware()` gains `authorize()`, `toHttpErrorResponse()` can carry a denied proof, and `describeKyaOs()` exposes what `/.well-known/mcp` advertises.

  The replay store is chosen by environment variables when no `nonceStore` is passed (`nonceStoreFromEnv()`): `KYAOS_NONCE_STORE` = `memory` (default), `redis` (`KYAOS_REDIS_URL`, `KYAOS_NONCE_KEY_PREFIX`) or `dynamo` (`KYAOS_DYNAMO_TABLE`, `KYAOS_DYNAMO_KEY_ATTRIBUTE`, `KYAOS_DYNAMO_TTL_ATTRIBUTE`, `KYAOS_DYNAMO_REGION`, `KYAOS_DYNAMO_ENDPOINT`). `ioredis`, `@aws-sdk/client-dynamodb` and `@aws-sdk/lib-dynamodb` are optional peer dependencies, loaded only when chosen. A bad setting or a missing package fails at startup (`kya.ready()`), never falling back to memory.

- dac99e5: KYA-OS story L3-C: `createLocalVerifier` verifies every status list's proof before reading a bit (unreachable, malformed, unsigned, badly signed, wrong-purpose and out-of-range lists read as revoked), caches lists and verdicts in a `StatusCache` (`statusCache` option; `RedisStatusCacheStore` shares it between instances) and exposes it as `verifier.statusCache`. `RevocationSignalClient` / `createRevocationSignalClient` receive Helix's revocation SETs over SSE (reconnecting) or RFC 8935 push (`webhookHandler()`), verify them and invalidate the cache. The default resolution fetch (`createResolutionFetch`) refuses non-https URLs, non-public IP literals, cross-origin redirects, slow and oversized bodies.
- 6d18999: KYA-OS story L3-D: forward delegation context on downstream calls (SPEC.md §8). `withDelegation(fetch, { signer })` attaches `KYA-OS-Delegation-Credential` (the chain), `KYA-OS-Delegation-Proof` (`mintDelegationProofJwt`, 60 s, `sub` the root hop's issuer), `KYA-OS-Agent-DID`, `KYA-OS-Session-Id` and, optionally, the advisory chain and scope headers, with re-delegation checked for attenuation and every attachment audited (`McpAuditTrail.outboundAttached` / `outboundAudit()`, `delegation.outbound_attached`). The guard verifies inbound delegation headers with the local verifier (`inboundDelegation`, `verifyInboundDelegationHeaders`; advisory headers never decide), caches chain verdicts by credential id (`VerificationCache`, dropped at once by a revocation signal), and keeps a `DelegationGraph` (L3.14 to L3.19). `AuthorizedCaller` gains `chain` and `forwardedBy`.
- c5e3cca: KYA-OS story L3-D follow-up: `inboundDelegation.forwarders` / `verifyInboundDelegationHeaders({ forwarders })` default to `'*'`, so a service accepts a chain forwarded by the service it was granted at, from any such service; the forwarder stays bound to the chain (its target or its leaf delegate). `[]` accepts only chains that target this service. The order-management sample reads `KYAOS_FORWARDERS=none` for that.
- f38dca2: KYA-OS story L3-H: the root of an agent's delegation chain is signed by the user's own pairwise did:key on Helix's consent page. `kyaos.consent` (service side: `createConsentRequest`, `withdrawConsent`; agent side: `awaitConsentHop`, `verifyConsentHop`, `renewConsentHop`, `renewBefore`, `ConsentHopKeeper`), `ConsentFlowError`. The middleware's `authorizationUrl` may be asynchronous; `createHelixConsent` makes it a consent request at Helix and `consentRetryAuthorizer` verifies a retry's credential with the local verifier. `HelixClient.issueServiceDelegationGrant` and `getAgentScopes` are removed with their routes.

### Patch Changes

- b921272: DID format: `didWebFor` takes the raw `host[:port]` and percent-encodes it once (a port's `:` becomes `%3A`); an encoded host or a segment holding `:` is refused. New `ownDidWebProblem` and `isRawDidWebHost`: an own-hosted did:web may have any path but no unencoded port; the custody client and `serveIdentity` refuse one.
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

## 0.4.0

### Minor Changes

- bda0a3c: Phase 1: the middleware is now a complete auth gate for an MCP server. Existing callers keep working (`X-Helix-VP`, `_meta["x-helix-vp"]` and `requiredScopes` are unchanged).

  **Credentials.** `Authorization: HelixVP <vp>` (alongside legacy `X-Helix-VP` and stdio `_meta["x-helix-vp"]`) and OAuth 2.1 `Authorization: Bearer` tokens. Conflicting credentials are rejected with `CREDENTIAL_CONFLICT`, never resolved by picking one. `client` is now optional (only needed to verify HelixID VPs).

  **OAuth.** `oauth` takes one trusted issuer or a list; a JWT is routed to its issuer by `iss`, and an issuer not in the list is refused without a network call.

  - JWT access tokens are verified against the issuer's JWKS (cached, refetched on key rotation). `requireAccessTokenType` enforces `typ: at+jwt`; `scopeClaims` names the claims that carry scopes.
  - Opaque tokens are checked by RFC 7662 introspection (`introspection: { clientId, clientSecret }`) at the one issuer configured for it. `introspectJwts` also introspects JWTs, so a revoked one is refused before it expires.
  - An entry may be just `{ issuer, audience }`: `jwks_uri` and `introspection_endpoint` are read from the issuer's metadata.
  - Presets for common providers: `entra()`, `auth0()`, `okta()`, `keycloak()`.
  - `validateOAuthToken` remains for credentials no standard describes (your own API keys as bearers).

  **Authorization.** Per-tool `toolScopes`, deny by default; `requiredScopes` remains the fallback.

  **HTTP.** `buildProtectedResourceMetadata` and `protectedResourceMetadataUrl` (RFC 9728), and `toHttpErrorResponse`: 401 / 400 / 403 with `Bearer` and `HelixVP` challenges, the 403 listing the scopes the tool requires. An authorization server that cannot be reached throws `AuthorizationServerUnavailableError`, which maps to no auth response: answer 5xx, never 401.

  **Audit.** `auditSink` receives `AUTHZ_GRANTED` / `AUTHZ_DENIED` for every identified caller; `createHelixAuditSink` writes them to `POST /v1/audit-log/events`.

  **Behaviour changes.**

  - A bearer token sent to a server with no OAuth configured is rejected (`OAUTH_TOKEN_INVALID`) instead of ignored.
  - A credential error raised by the HelixID API during verification (a revoked or expired credential, a VP for another service) is reported as `VP_VERIFICATION_FAILED` rather than passed through.
  - Token segments must be canonical, unpadded base64url.

## 0.3.1

### Patch Changes

- 5c2fcda: Publish from CI via npm trusted publishing (OIDC) with provenance. No code
  changes: the previous versions of these three packages were published by hand
  because they had no trusted publisher configured on npm.

## 0.3.0

### Minor Changes

- e495dea: VP transport and SDK-API-only revamp.

  `@helixid/sdk-js` (breaking):

  - `issueGrant` / `revokeGrant` and the prepare/finalize client calls (`prepareGrant`, `finalizeGrant`) are removed. Grants are issued by the API: `HelixClient.createService`, `issueServiceDelegationGrant` (with `revokeExisting` and `allowDelegation`) and `registerVC`.
  - `HelixClient` sends the account API key on every call in enterprise mode.
  - New `vp-transport` module: `HELIX_VP_HEADER` / `HELIX_VP_META_KEY`, `encodeHelixVP` / `decodeHelixVP`, `helixVPHeaders`, `readHelixVPHeader`, `readHelixVPMeta`. A VP travels in the `X-Helix-VP` header over HTTP, or in MCP `_meta["x-helix-vp"]`.

  `@helixid/langchain` (breaking): `HelixIDMiddleware` is replaced by `HelixIDToolWrapper` (`HelixIDToolWrapperOptions`); `currentHelixVPHeaders` exposes the headers for the current tool call.

  `@helixid/mcp-middleware`: the VP is read from `_meta["x-helix-vp"]` or the `X-Helix-VP` header instead of `_helixVP` in the tool input; `expectedTargetService` option.

  `@helixid/cli`, `@helixid/did-hedera`: `allowDelegation` on the delegation-grant schema; clearer "no VP" error.

### Patch Changes

- Updated dependencies [cc1d8b9]
- Updated dependencies [e495dea]
  - @helixid/sdk-js@0.6.0

## 0.1.6

### Patch Changes

- Updated dependencies [e8fcb27]
  - @helixid/sdk-js@0.4.0

## 0.1.5

### Patch Changes

- Updated dependencies [ee2b9e9]
- Updated dependencies [8066fcc]
  - @helixid/sdk-js@0.3.0

## 0.1.3

### Patch Changes

- Updated dependencies [8dc8a4d]
  - @helixid/sdk-js@0.2.0
