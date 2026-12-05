---
"@helixid/sdk-js": minor
---

`kyaos.connections`: `list(userRef)` returns the user's live connections held by the agent, and `disconnect({ connector, userRef, label? })` revokes one by the same target `getToken` takes (Helix revokes the grant VC and the upstream token). `kyaos.connections.tools(client, { userRef })` returns them as two chat tools, `list_connections` and `disconnect_connection`, for the agent's LLM. All connector-agnostic.

`kyaos.connections` also knows the `github-app` connector (Helix's GitHub App): `repoScope('read' | 'write', 'owner/repo')` builds its per-repository scopes, and each `getToken` returns a GitHub installation token narrowed to the repositories and access asked.
