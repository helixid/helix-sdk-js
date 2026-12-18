---
'@helixid/sdk-js': minor
---

GitHub permissions beyond the code. Needs a Helix server with the GitHub permissions change for the new scopes and the replacement fields; older servers refuse the new kinds and send no replacement fields.

- `kyaos.connections.githubScope(kind, level, 'owner/repo')` builds a `github-app` scope for one repository: `repo` (read or write), `pulls` (read or write), `issues` (read or write), `checks` (read) and `workflows` (write). Any other kind or level, or a repository that is not `owner/repo`, throws `invalid_scope`. The types are `GitHubScopeKind`, `GitHubScopeLevel` and `GitHubScopeLevels`; `GITHUB_SCOPE_LEVELS` maps each kind to its levels. `repoScope` still works and is `githubScope('repo', ...)`.
- `kyaos.connections.describeScope(scope)` says a scope in words, as the consent page does ("Open and update pull requests in acme/api"); `scopesInWords(scopes)` says several in the middle of a sentence.
- `connect`: when the user's active connection doesn't cover everything asked, a `link_created` or `link_reused` answer carries `missingScopes` (what it lacks) and `replaces` (its id). Approving the link replaces the old connection; declining leaves it as it was.
- `request_connection` takes `extras`: `pulls`, `issues:read`, `issues:write`, `checks` and `workflows` (with `access: 'write'` only; not both issues levels). Its description tells the model when to ask for each. When the link replaces the user's connection, the answer adds `missingScopes` and a `message` saying what the current connection lacks. `ConnectionTool.inputSchema` properties can now be a list of strings (`ConnectionToolProperty`).
- The README covers the scopes, `gh pr create` (it needs `pulls:write`, plus `repo:write` to push the branch), the replacing link, and the `upstream_permission_missing` refusal with its link to the GitHub App's settings.
