# Connect GitHub: starter

Connects a user's GitHub account to your agent through Helix, then clones one
repository with a token Helix mints for it. It runs on the published
`@helixid/sdk-js`; you need only an agent (no service of your own).

The agent's base visa must carry `github:repo:read` (set in the console).

```bash
npm install
export HELIX_AGENT_DID=did:web:...   # the agent, from the console
export HELIX_API_KEY=...             # the agent's API key, from the console
export REPO=octo-org/website         # the repository to clone
export APP_USER_ID=u_42              # your app's own id for the person
npm start
```

The first run prints a link: the user approves on Helix, signs in at GitHub
and installs Helix's GitHub App on the repository. A second run prints
"Already connected." and clones straight away. A refusal prints Helix's
reason and, when there is one, the console link where the agent's owner
fixes it.

More in the SDK README's "Connect GitHub" section.
