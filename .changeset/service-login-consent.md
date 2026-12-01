---
'@helixid/sdk-js': major
'@helixid/mcp-middleware': major
---

Consent that starts at the service. `createServiceLoginConsent` (mcp-middleware) points the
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
