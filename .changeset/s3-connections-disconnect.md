---
"@helixid/sdk-js": minor
---

`kyaos.connections`: `list(userRef)` returns the user's live connections held by the agent, and `disconnect({ connector, userRef, label? })` revokes every connection the agent holds there (each grant VC and its upstream tokens; `RevokeResult.connections` lists them). A user's connections at one connector live side by side; `getToken` by connector + user uses the newest whose grant covers the asked scope. `kyaos.connections.tools(client, { userRef })` returns them as two chat tools, `list_connections` and `disconnect_connection`, for the agent's LLM. All connector-agnostic.

`kyaos.connections` also knows the `github-app` connector (Helix's GitHub App): `repoScope('read' | 'write', 'owner/repo')` builds its per-repository scopes, and each `getToken` returns a GitHub installation token narrowed to the repositories and access asked.
