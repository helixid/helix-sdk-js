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
