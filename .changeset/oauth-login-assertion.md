---
'@helixid/sdk-js': minor
---

`kyaos.consent.signOAuthLoginAssertion` signs the login assertion (`helix-oauth-login+jwt`) a provider sends to
HelixID's OAuth authorization server once its own login page has signed the user in, for the authorization named by
the `helix_authorization` parameter (`OAUTH_AUTHORIZATION_PARAM`). `oauthLoginUrl` builds the
`/oauth/authorize/login` URL to redirect the browser to. Assertions live at most 120 seconds (`OAUTH_LOGIN_MAX_SECONDS`).
