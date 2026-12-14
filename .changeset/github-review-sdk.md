---
'@helixid/sdk-js': major
---

GitHub connection review. Needs a Helix server with helix-server-enterprise #47 (it reads `appUserId` and `returnUrl`, and answers `outcome` and fix links).

Breaking:

- zod 4 (4.6.6 or newer) instead of zod 3, for the zod 3 security advisory. The package exports zod schemas (`auditProducerEventSchema`, `signerRefSchema`, `evidenceRefSchema`, `partyRefSchema`, `auditEventDetailsSchema`, `authorizationEvidenceSchema`): they are zod 4 schemas now, with zod 4's types and error shape, and `validateAuditEvent` issue messages are zod 4's.
- `kyaos.connections.connect` answers a union by `outcome`: `link_created` (a new link), `link_reused` (the link still waiting for the same request, the same URL) or `already_connected` (an active connection already covers everything asked: no `authorizationUrl`, nothing for the user to do).
- The `github` (OAuth app) entry is gone from `CONNECTOR_RESOURCES`: GitHub is `github-app`. A `{ connector: 'github' }` token target with no `resource` now throws `connection_resource_required`.
- `ConnectInput`, `TokenTarget` and `ConnectionToolsOptions` are type aliases now (they take `appUserId` or `userRef`).
- The connection requests sign `appUserId` where they signed `userRef`.

New:

- `appUserId`, your app's own id for the person, replaces `userRef` in `kyaos.connections` (connect, getToken, disconnect, list, tools) and `forUser` in `kyaos.consent` (`callWithConsent`, `findChallengeConsent`, `awaitChallengeConsent`, `findFiledConsentGrants`) and `helixTransport` (`user`). The old names stay as deprecated aliases; given with different values, the call is refused (`invalid_request` for connections, `app_user_id_conflict` for consent). The consent requests still send it as `forUser`, which every Helix reads. `Connection` gains `appUserId`.
- `connect` takes `returnUrl` (one of the agent's allowed return URLs); `waitUntilActive` takes `connect`'s result and returns at once when it was `already_connected`.
- `ConnectionFlowError.fixUrl` and `ConsentFlowError.fixUrl`: the console page where a refusal is fixed, from `error.fixUrl` or the token endpoint's `error_uri`. The chat tools pass it to the model.
- `kyaos.connections.gitEnv(token)`: the environment for one `git` or `gh` command, the token in a per-command `http.https://github.com/.extraheader` (`GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_0` / `GIT_CONFIG_VALUE_0`, never in a URL or `.git/config`) and `GH_TOKEN`.
- A size limit on documents from outside (Entity Cards, credentials and hops, status lists, JWTs and JWS, audit events), checked before validation: 1 MiB by default, changed with `setMaxDocumentBytes`, or per call with `maxDocumentBytes` on the status list readers and fetcher and `validateJsonSchema`.
- The README's "Connect GitHub" section covers `appUserId`, the outcomes, the return URL, fix links, the `git` / `gh` recipe, and links the new `examples/connect-github` starter.
