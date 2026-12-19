---
'@helixid/mcp-middleware': minor
---

Per-tool "credentials required": `credentialsRequired: true` (every gated method) or
`tools[name].credentialsRequired` (one tool; `false` exempts it) refuses callers that are not verified agents — a
provider's own key (`legacy`) or a third-party OAuth token — while KYA-OS and HelixID OAuth (`helixOAuth`) agents pass.
Checked after the scopes and before the level. The refusal is `CredentialsRequiredError` (`CREDENTIALS_REQUIRED`),
answered 401 with `WWW-Authenticate: Bearer error="insufficient_user_authentication"` and the upgrade message, and a
body `upgrade: { message, url?, authorization_servers }`; it is audited as `authorization.denied` with reason
`credentials_required`. `upgrade: { message?, url? }` sets what callers are told (default `DEFAULT_UPGRADE_MESSAGE`).
`helixMcpGate` now advertises the issuer of each `helixOAuth()` entry as its RFC 9728 `authorization_servers` when
`authorizationServers` is not given.
