---
'@helixid/sdk-js': minor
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
keeps each grant under the agent's own id for the person (`forUser`, the new name of `user`) and the service, in
memory or in any `ConsentGrantStore` (`FileConsentGrantStore` keeps them across restarts). The service side sends
the challenge's start reference with the consent request and asks Helix to reuse a live grant: after a restart
the user is sent straight back, with no second Allow.
