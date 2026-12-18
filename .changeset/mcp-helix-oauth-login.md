---
'@helixid/mcp-middleware': minor
---

`createHelixOAuthLogin({ helixUrl, serviceDid, signer })` for MCP servers whose clients sign in through HelixID's
OAuth authorization server: on the provider's login page, `authorizationIdOf(url)` reads the `helix_authorization`
parameter Helix sent, and after the provider's own login `complete(authorizationId, serviceUserId)` signs the login
assertion and answers the Helix URL to redirect the browser to. `helixUrl` is required; there is no default.
