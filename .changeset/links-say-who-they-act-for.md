---
'@helixid/sdk-js': major
'@helixid/mcp-middleware': major
---

Every delegation link says who the chain acts on behalf of, and a service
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
