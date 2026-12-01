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
