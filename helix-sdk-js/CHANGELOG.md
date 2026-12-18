# @helixid/sdk-js

## 4.1.0

### Minor Changes

- 8fbc23c: GitHub permissions beyond the code. Needs a Helix server with the GitHub permissions change for the new scopes and the replacement fields; older servers refuse the new kinds and send no replacement fields.

  - `kyaos.connections.githubScope(kind, level, 'owner/repo')` builds a `github-app` scope for one repository: `repo` (read or write), `pulls` (read or write), `issues` (read or write), `checks` (read) and `workflows` (write). Any other kind or level, or a repository that is not `owner/repo`, throws `invalid_scope`. The types are `GitHubScopeKind`, `GitHubScopeLevel` and `GitHubScopeLevels`; `GITHUB_SCOPE_LEVELS` maps each kind to its levels. `repoScope` still works and is `githubScope('repo', ...)`.
  - `kyaos.connections.describeScope(scope)` says a scope in words, as the consent page does ("Open and update pull requests in acme/api"); `scopesInWords(scopes)` says several in the middle of a sentence.
  - `connect`: when the user's active connection doesn't cover everything asked, a `link_created` or `link_reused` answer carries `missingScopes` (what it lacks) and `replaces` (its id). Approving the link replaces the old connection; declining leaves it as it was.
  - `request_connection` takes `extras`: `pulls`, `issues:read`, `issues:write`, `checks` and `workflows` (with `access: 'write'` only; not both issues levels). Its description tells the model when to ask for each. When the link replaces the user's connection, the answer adds `missingScopes` and a `message` saying what the current connection lacks. `ConnectionTool.inputSchema` properties can now be a list of strings (`ConnectionToolProperty`).
  - The README covers the scopes, `gh pr create` (it needs `pulls:write`, plus `repo:write` to push the branch), the replacing link, and the `upstream_permission_missing` refusal with its link to the GitHub App's settings.

## 4.0.0

### Major Changes

- 056c5a4: GitHub connection review. Made for a Helix server with helix-server-enterprise #47 (it reads `appUserId` and `returnUrl`, and answers `outcome` and fix links). The connection requests also sign `userRef` with the same value as `appUserId`, and an answer with no `outcome` reads as `link_created`, so connect, getToken, list and disconnect still work with a server from before #47.

  Breaking:

  - zod 4 (4.6.6 or newer) instead of zod 3, for the zod 3 security advisory. The package exports zod schemas (`auditProducerEventSchema`, `signerRefSchema`, `evidenceRefSchema`, `partyRefSchema`, `auditEventDetailsSchema`, `authorizationEvidenceSchema`): they are zod 4 schemas now, with zod 4's types and error shape, and `validateAuditEvent` issue messages are zod 4's.
  - `kyaos.connections.connect` answers a union by `outcome`: `link_created` (a new link), `link_reused` (the link still waiting for the same request, the same URL) or `already_connected` (an active connection already covers everything asked: no `authorizationUrl`, nothing for the user to do).
  - The `github` (OAuth app) entry is gone from `CONNECTOR_RESOURCES`: GitHub is `github-app`. A `{ connector: 'github' }` token target with no `resource` now throws `connection_resource_required`.
  - `ConnectInput`, `TokenTarget` and `ConnectionToolsOptions` are type aliases now (they take `appUserId` or `userRef`).
  - The connection requests sign `appUserId` where they signed `userRef` (and `userRef` too, with the same value, for older servers).
  - `getToken(target, options)` needs `options.scope`: a token always names its scope, and Helix (#47) refuses a token request without one. Called without a scope (left out, empty, or a blank entry), it throws `ConnectionFlowError` with reason `scope_required` ("Name the scope, e.g. repo:read:owner/repo") and sends nothing. `TokenOptions.scope` is required in the types, and `options` is no longer optional. `ConnectionReasons.SCOPE_REQUIRED` is new.
  - `getToken` throws `ConnectionFlowError` (`connection_refused`, HTTP 502) when Helix's token answer has no access token, where it returned an `accessToken` of `undefined`.

  New:

  - `appUserId`, your app's own id for the person, replaces `userRef` in `kyaos.connections` (connect, getToken, disconnect, list, tools) and `forUser` in `kyaos.consent` (`callWithConsent`, `findChallengeConsent`, `awaitChallengeConsent`, `findFiledConsentGrants`) and `helixTransport` (`user`). The old names stay as deprecated aliases; given with different values, the call is refused (`invalid_request` for connections, `app_user_id_conflict` for consent). The consent requests still send it as `forUser`, which every Helix reads. `Connection` gains `appUserId`.
  - `connect` takes `returnUrl` (one of the agent's allowed return URLs); `waitUntilActive` takes `connect`'s result and returns at once when it was `already_connected`.
  - A third chat tool in `kyaos.connections.tools`: `request_connection`, after `list_connections` and `disconnect_connection`. It takes `{ repository: 'owner/repo', access: 'read' | 'write' }`, calls `connect` for `github-app` with the tools' `appUserId`, and answers `{ ok: true, status: 'link', authorizationUrl, expiresAt, connectionId }` (`link_created` or `link_reused`) or `{ ok: true, status: 'already_connected', connectionId }`, never a token; refusals as the other tools (`{ ok: false, error, message, fixUrl? }`). Its description tells the model to show the link and wait, and that `already_connected` means carry on.
  - `list` takes `userRef`, the earlier name of `appUserId`, in its options (`list(undefined, { userRef })`), as Python's `list` takes `user_ref`.
  - `ConnectionFlowError.fixUrl` and `ConsentFlowError.fixUrl`: the console page where a refusal is fixed, from `error.fixUrl` or the token endpoint's `error_uri`. The chat tools pass it to the model.
  - `kyaos.connections.gitEnv(token)`: the environment for one `git` or `gh` command, the token in a per-command `http.https://github.com/.extraheader` (`GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_0` / `GIT_CONFIG_VALUE_0`, never in a URL or `.git/config`) and `GH_TOKEN`. Merged over an environment that already sets those `GIT_CONFIG_*` variables, it replaces them.
  - A size limit on documents from outside (Entity Cards, credentials and hops, status lists, JWTs and JWS, audit events), checked before validation: 1 MiB by default, changed with `setMaxDocumentBytes`, or per call with `maxDocumentBytes` on the status list readers and fetcher and `validateJsonSchema`. Where the SDK fetches a document itself (`createStatusListFetcher`, Entity Card and DID document resolution, the did:web resolver, the hand-off's card read), the raw body is measured before it is parsed: a declared `content-length` over the limit is refused unread, and a streamed body is read only up to the limit. An oversized list is `status_list_malformed`, a card or DID document `card_unavailable` / `did_document_unavailable`, and a did:web document resolves to `null`: the codes those cases already had.
  - A signing failure in `kyaos.connections` is a `ConnectionFlowError`, and the chat tools return it to the model instead of throwing: `connection_refused` with Helix's code when Helix would not sign for the agent, otherwise `signing_failed` (HTTP 503). Nothing is sent to the connections API. `ConnectionReasons.SIGNING_FAILED` is new.
  - The README's "Connect GitHub" section covers `appUserId`, the outcomes, the return URL, fix links, the `git` / `gh` recipe, and links the new `examples/connect-github` starter.

### Patch Changes

- 48ffde2: `kyaos.connections`: `getToken({ connection: id })` no longer needs `resource`. Left out, none is sent and Helix uses the resource of the connection's connector. This needs a Helix server that defaults it. The `{ connector, userRef }` form still fills `resource` from `CONNECTOR_RESOURCES`. The README has a new "Connect GitHub" section.

## 3.2.0

### Minor Changes

- 3f20106: `kyaos.connections.tools`: `disconnect_connection` no longer needs the service named. With no `connector`, it lists the user's connected accounts: when there is exactly one (one connector and label; a read and a later write grant there count as one), it disconnects it; when there are several, it answers `connector_required` with the list so the model can ask which one; with none, `connection_not_found`.

## 3.1.0

### Minor Changes

- cd19b47: S3 flow 1: `kyaos.connections` lets an agent link its user's upstream account (GitHub first) through Helix and get that user's upstream token by RFC 8693 token exchange (`connect`, `status`, `waitUntilActive`, `getToken`, `revoke`). Every call is a request the agent signs with its DID key. Each active connection carries the grant VC the user's consent produced (`connection.grant`); `getToken(..., { grant })` names it.
- 851870b: `kyaos.connections`: `list(userRef)` returns the user's live connections held by the agent, and `disconnect({ connector, userRef, label? })` revokes every connection the agent holds there (each grant VC and its upstream tokens; `RevokeResult.connections` lists them). A user's connections at one connector live side by side; `getToken` by connector + user uses the newest whose grant covers the asked scope. `kyaos.connections.tools(client, { userRef })` returns them as two chat tools, `list_connections` and `disconnect_connection`, for the agent's LLM. All connector-agnostic.

  `kyaos.connections` also knows the `github-app` connector (Helix's GitHub App): `repoScope('read' | 'write', 'owner/repo')` builds its per-repository scopes, and each `getToken` returns a GitHub installation token narrowed to the repositories and access asked.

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

- b37924e: Status lists encode the same on every platform: the gzip header's OS byte is set to 255 ("unknown") instead of
  the machine's (3 on Linux, 19 on macOS). Decoding is unchanged; lists encoded before still read.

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

## 1.0.1

### Patch Changes

- 5f72456: `helix init` / `helix activate`, own hosting: `card.json` is rewritten on activation only when Helix returns a different card (an older Helix that issues the credentials at activation). With a current Helix the card written by `helix init` is final, and the CLI says Helix activates the agent once both documents resolve, with `helix activate` to check now.

## 1.0.0

### Major Changes

- f69bb66: KYA-OS story C-C: the Helix VP format is removed with no backward compatibility. Gone from `@helixid/sdk-js`: `HelixClient.signVP()` and `HelixClient.verifyVP()`, `VPBuilder` and `VPBuilderOptions`, the local `verifyVP()`, `checkScope()` / `requireScope()` (they read a VP verification result), the types `SignedVP`, `VerifyVPOptions`, `VerifyVPResult` and `VerifyVPApiResult`, `VPMissingError` and the `VP_MISSING` code, and the `vp-builder.json` golden vector. An agent signs each request with `kyaos.withRequestProof(call, signer, {audience})`; a service verifies it in-process with `kyaos.verifier.verify()` or `@helixid/mcp-middleware`. `@helixid/langchain`: `encodeBase64UrlJson` (the VP header encoder) is removed. `@helixid/cli` and `@helixid/did-hedera`: their copies of the error catalog drop `VPMissingError` / `VP_MISSING`, and the CLI no longer points to `signVP()`.
- 8d0823d: KYA-OS story C-C: the per-request holder-of-key proof. `kyaos.mintRequestProof(call, signer, {audience, cnfJkt?})`, `kyaos.requestHashContentDigest(call)` (`sha-256=:<base64>:`), `kyaos.attachChain(hops)` and `kyaos.withRequestProof()` put an `org.kya-os/proof.v1` signed by the agent's own Signer at `_meta["org.kya-os/request-proof"]` and its delegation chain at `_meta["org.kya-os/delegation-chain"]`. The verifier checks the proof in the exact SPEC-ENTITY-CARD §11.2 order (`kyaos.verifier.verifyRequestProof`, used by `verify()`), can verify a chain without a proof (`requireProof: false`, at most L2) and reports `agentDid` and `proofFloor`; `deriveConformanceLevel` also takes a `{ok}` proof floor. The X-Helix-VP carrier is removed with no backward compatibility (`HELIX_VP_HEADER`, `HELIX_VP_META_KEY`, `encodeHelixVP`, `decodeHelixVP`, `helixVPHeaders`, `readHelixVPHeader`, `readHelixVPMeta`); `HeadersLike` stays. `@helixid/langchain`: `HelixIDToolWrapper(tool, {signer, audience, chain?, cnfJkt?})` and `signCurrentRequest(call)` replace the per-call VP and `currentHelixVPHeaders()`.
- f38dca2: KYA-OS story L3-H: the root of an agent's delegation chain is signed by the user's own pairwise did:key on Helix's consent page. `kyaos.consent` (service side: `createConsentRequest`, `withdrawConsent`; agent side: `awaitConsentHop`, `verifyConsentHop`, `renewConsentHop`, `renewBefore`, `ConsentHopKeeper`), `ConsentFlowError`. The middleware's `authorizationUrl` may be asynchronous; `createHelixConsent` makes it a consent request at Helix and `consentRetryAuthorizer` verifies a retry's credential with the local verifier. `HelixClient.issueServiceDelegationGrant` and `getAgentScopes` are removed with their routes.

### Minor Changes

- 973ae0f: KYA-OS story C-E: key rotation. `rotateKey()` generates the new key client side and registers only its public half, the current key signing the rotation (`HelixCustodyClient.rotateKey`, `revokeKey`). The verifier picks the key by `kid` and checks the proof's `created` (or `iat`) against that key's `validUntil`; a key marked `revoked` verifies nothing (`key_revoked`, `key_superseded`, `jws_key_revoked`, `jws_key_superseded`). `createDidResolver` refuses a DID document whose `rotationSequence` is lower than one already seen (`did_document_stale`, `RotationSequenceGuard`); `projectJwks` / `readJwks` do the same for `jwks.json`. `finalizeRotation` now returns `retired`. `reissueHop` lets an issuer that holds its own key reissue its hop for a delegate's new key (the rotate result's `pendingIssuers`), with `signDataIntegrity` from the custody module.
- b921272: DID format: `didWebFor` takes the raw `host[:port]` and percent-encodes it once (a port's `:` becomes `%3A`); an encoded host or a segment holding `:` is refused. New `ownDidWebProblem` and `isRawDidWebHost`: an own-hosted did:web may have any path but no unencoded port; the custody client and `serveIdentity` refuse one.
- 086670b: KYA-OS story F-1 follow-up: `HelixClient.delegateAuthority()` is removed. It called `POST /v1/agents/:did/delegate` (or `/v1/custodial-agents/:did/delegate`), which F-1 removed from core and enterprise retires. Delegation is now a hop chain: `POST /v1/grants` and `POST /v1/grants/:id/hops`.
- 7a0f7b0: KYA-OS story F-2: `kyaos.verifier.verify(input, seams, options)` verifies a KYA-OS request proof (`org.kya-os/proof.v1`, or the legacy `org.kya-os/proof@1`) and the delegation chain the request carries, in-process: SPEC-ENTITY-CARD §11.2 order, chain length bounded before parsing, per-hop `eddsa-jcs-2022` proofs, attenuation, status through the `fetchStatusList` seam, `responsibleParty === issuer(rootVC)` and `leafInvoker === proof.did`, level per §9.4. Seams (`resolveDid`, `resolveDidKeys`, `fetchStatusList`, `resolveCard`, `nonceStore`, `clock`, `trustedIssuers`) are injected; a missing one fails closed with its reason code (`kyaos.verifier.ReasonCodes`). `kyaos.verifier.signRequestProof` mints a proof. `kyaos.conformance.HelixConformanceAdapter` runs the KYA-OS vectors.
- 0040d7b: KYA-OS story F-3: custody preference. `helixInit` (self-custody onboarding: the key is generated client side, only the public JWK and a proof of possession are sent, `did.json` and `card.json` written to an output directory, own-domain resolution checked before activation), `activateAgent`, `changeToSelfCustody`, `HelixCustodialSigner` (custodial agents sign through the API), `EnvSigner`, the `Signer` the agent runtime takes (`VPBuilder.signWith`), and `HelixCustodyClient` for the custody endpoints.
- 3728b59: KYA-OS story F-3 follow-up: an own-hosted agent's card carries what its credentials say. On activation Helix returns the card with the agent's capability attestations, responsible party and revocation entry; `activateAgent()` (and `helixInit()` when it activates) rewrites `card.json` in the output directory and reports `cardUpdated: true`. `helix init` and `helix activate` tell the owner to republish it at the card URL.
- 1068d5d: Registry v3: `kyaos.registry.createRegistryClient` for the Helix agent registry ("Make discoverable", signed registration and withdrawal); discoverable never gates access. Own authority: an agent with no delegation chain may act on the capabilities Helix attested on its card, within the scopes the service offers. `createLocalVerifier` now allows it by default (`allowOwnAuthority: false` opts out); a tool that needs the user's consent sets `requireDelegation`. The verifier's new `ownAuthorityCatalog` keeps calls with a chain unchanged. MCP gate: every method is gated (except `initialize`, `notifications/initialized`, `tools/list`), resource and prompt scopes, unidentified refusals audited; `helixMcpGate` wraps a server in one line.
- 1b596b1: KYA-OS discovery, client side (story L1-D): `kyaos.fetchWellKnownMcp(origin)` and `kyaos.readWellKnownMcp(document)` read a server's `/.well-known/mcp`, check it the way the schema does, resolve relative endpoints and fill `clockSkewSeconds` with the default when absent, so a client can apply the advertised skew to its handshake timing and to `verifyResponseProof`.
- f22cd08: KYA-OS story L2-A: the SDK carries its own `kyaos` namespace (RFC 8785 canonical JSON hashing, EdDSA JWS and the `Signer`, ported from helix-core), the session handshake helpers, the SPEC §7.3 request and response hashes, and `verifyResponseProof()`, which checks a server's detached response proof against its DID by recomputing both hashes. New errors `InvalidJWSError` and `ResponseProofError`.
- dac99e5: KYA-OS story L3-C: `kyaos.verifier` reads status lists the SPEC.md §6.6 way. `readBitstringStatusList` and `readStatusList2021` verify the list's own proof (`eddsa-jcs-2022` or `Ed25519Signature2020`) before decoding any bit; `createStatusListFetcher` fetches through an injected (Safe)fetch; the keeper rules (`keeper`, `statusConfiguration`) decide whose list counts. `createRevocationChecker` (the new `checkRevocation` seam, `{revoked, fresh}`, fail-closed) caches lists and verdicts in a `StatusCache` (`statusCacheTtl`, `highPrivilegeScopes` ≤ 60 s, `invalidate(credentialId)`); `checkChainRevocation` walks a chain root to leaf. `signRevocationSignal` / `verifyRevocationSignal` are the RFC 8417 SET of one revoked credential. New reason codes `status_list_malformed`, `status_list_proof_invalid`. The conformance `status-list` category now runs through these production readers.

### Patch Changes

- 7049359: KYA-OS story F-1 fix: a signer for a did:key DID now defaults its kid to the did:key multibase value (`did:key:z…#z…`), the one verification method a did:key document defines, instead of `key-1`. `kyaos.defaultKidFragment(did)` gives the rule; `kyaos.EnvSigner` and the custody `EnvSigner` / `kidFragment` use it. An explicit kid is unchanged; other DIDs keep `key-1`.

## 0.6.0

### Minor Changes

- cc1d8b9: Consent scopes come from the agent's own credential.

  - `HelixClient.getAgentScopes({ serviceDid, agentDid })` returns the scopes the agent holds as itself (its active onboarding credentials, never delegated ones).
  - `issueServiceDelegationGrant` accepts `allowDelegation`; the grant schema carries it.
  - Widget (breaking): `resolveConsentScopes` now takes `{ serviceDid, agentDid, serviceScopes, client }` and returns the service's scopes the agent holds, plus `accept-terms`. `mcpServerUrl` and `curatedFallback` are gone: building the service's scope list is the SP's job. It throws `ConsentNoGrantableScopesError` when nothing is shared and `AgentScopesLookupError` when the lookup fails, instead of falling back to the full catalog.
  - Widget: `offerDelegationChoice` prop, `setAllowDelegation()`, and `allowDelegation` on the selection.

- e495dea: VP transport and SDK-API-only revamp.

  `@helixid/sdk-js` (breaking):

  - `issueGrant` / `revokeGrant` and the prepare/finalize client calls (`prepareGrant`, `finalizeGrant`) are removed. Grants are issued by the API: `HelixClient.createService`, `issueServiceDelegationGrant` (with `revokeExisting` and `allowDelegation`) and `registerVC`.
  - `HelixClient` sends the account API key on every call in enterprise mode.
  - New `vp-transport` module: `HELIX_VP_HEADER` / `HELIX_VP_META_KEY`, `encodeHelixVP` / `decodeHelixVP`, `helixVPHeaders`, `readHelixVPHeader`, `readHelixVPMeta`. A VP travels in the `X-Helix-VP` header over HTTP, or in MCP `_meta["x-helix-vp"]`.

  `@helixid/langchain` (breaking): `HelixIDMiddleware` is replaced by `HelixIDToolWrapper` (`HelixIDToolWrapperOptions`); `currentHelixVPHeaders` exposes the headers for the current tool call.

  `@helixid/mcp-middleware`: the VP is read from `_meta["x-helix-vp"]` or the `X-Helix-VP` header instead of `_helixVP` in the tool input; `expectedTargetService` option.

  `@helixid/cli`, `@helixid/did-hedera`: `allowDelegation` on the delegation-grant schema; clearer "no VP" error.

## 0.4.0

### Minor Changes

- e8fcb27: `HelixClient`'s constructor now also accepts a single `HelixClientOptions` object with no leading URL argument (`new HelixClient({ apiKey })`), in addition to the existing `(apiUrl?)` and `(baseUrl?, options?)` forms.

## 0.3.0

### Minor Changes

- ee2b9e9: `HelixClient`'s enterprise-mode default `baseUrl` (used when `apiKey` is given with no explicit URL) now points at the hosted HelixID API (`https://api.helixid.dev`) instead of `http://localhost:3000`, and no longer falls back to a `HELIX_API_URL` environment variable — pass the URL explicitly to override the default.

  Also removes the `(http: HttpAdapter, baseUrl: string)` constructor overload entirely (a breaking change, hence the minor bump under 0.x).

- 8066fcc: Fix credential verification for delegated presentations.

## 0.2.0

### Minor Changes

- 8dc8a4d: Release the changes accumulated on `main` since the last manual npm publish (0.1.7 / 0.1.1 / 0.1.1, 2026-07-11) that were never pushed to npm:

  - `HelixClient`: enterprise account-scoped mode for `signVP()`, API-key auth with a default `baseUrl`, and `delegateAuthority()`
  - Removed the account (email/password) login fallback from `HelixClient`
  - Agent self-custody retired across the SDK/CLI/MCP/LangChain surface
  - Pluggable `WalletStorage` threaded through `HelixClientOptions`; new `helix agent onboard` CLI command
