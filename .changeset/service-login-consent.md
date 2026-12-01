---
'@helixid/sdk-js': minor
'@helixid/mcp-middleware': minor
---

Consent that starts at the service. `createServiceLoginConsent` (mcp-middleware) points the
`needs_authorization` challenge at the service's own page; after the service logs its user in,
`start(startId, userId)` creates the consent request at Helix for that user, signs a consent pass and answers
the Helix page URL to redirect to. `kyaos.consent.signConsentPass` and `consentPageUrl` do the same steps on
their own. Helix's consent page opens only with such a pass.
