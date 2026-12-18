# @helixid/cli

Platform Operator CLI for HelixID setup-time operations. The binary is named `helix`.

All wallet encryption uses `HELIX_WALLET_PASSPHRASE` from the environment — never pass a passphrase on the command line.

## Install

From the monorepo root:

```bash
nvm use
pnpm install
pnpm --filter @helixid/cli build
```

Run locally during development:

```bash
pnpm exec tsx src/bin/helix.ts did create --method web --domain example.com --wallet ./issuer.enc
```

## Commands

### `helix did create`

Create an encrypted wallet and DID. For `--method web`, the command also
creates the issuer's initial status list by default — one command, two
artifacts, both of which need hosting on your domain:

1. the DID document at `https://<domain>/.well-known/did.json`, and
2. the status list JSON at the `--status-list-base-url` (default
   `https://<domain>/.well-known/helix-status-list.json`).

Pick a generous `--status-list-length` (default 131072 bits; 100k+ is
recommended — unused bits are free, and grant/credential indices are assigned
randomly within the list).

```bash
export HELIX_WALLET_PASSPHRASE='your-secret'

# Issuer (did:web) — also writes status-list.json next to the wallet file
helix did create --method web --domain example.com --wallet ./issuer.enc

# Issuer without the status-list step (previous behavior)
helix did create --method web --domain example.com --wallet ./issuer.enc --no-status-list
```

Agents don't use this command. An agent is created in the console: by
default Helix holds its key and hosts its DID document. To keep your own key,
use `helix init` (below).

Status-list flags (did:web only): `--no-status-list` to opt out,
`--status-list-length <bits>`, `--status-list-output <path>`,
`--status-list-base-url <url>`.

### `helix issuer init`

Verify an issuer wallet loads correctly.

```bash
helix issuer init --wallet ./issuer.enc
```

### `helix status-list create`

Create a signed BitstringStatusList credential file.

```bash
helix status-list create \
  --length 131072 \
  --output ./public/status/1.json \
  --base-url https://example.com/status/1 \
  --wallet ./issuer.enc
```

### `helix vc issue`

Issue a `HelixAgentCredential` and update the status list file.

```bash
helix vc issue \
  --agent-did did:key:z6Mk... \
  --scopes read:orders,write:bookings \
  --expires 90d \
  --status-list ./public/status/1.json \
  --base-url https://example.com/status/1 \
  --wallet ./issuer.enc \
  --output ./vc-agent-001.json
```

Send the output VC file to the agent out of band. The agent stores it with `wallet.addCredential(vc)`.

### `helix revoke`

Revoke a credential by flipping its status list bit.

```bash
helix revoke \
  --vc-id urn:uuid:abc-123 \
  --status-list ./public/status/1.json \
  --wallet ./issuer.enc
```

### `helix wallet inspect`

Inspect wallet metadata without printing the private key.

```bash
helix wallet inspect --wallet ./agent.enc
```

### `helix init` (self-custody onboarding)

Onboards an agent whose key stays with you (KYA-OS story F-3). Take the
enrollment token the console gives you for a self-custody agent:

```bash
helix init --token enroll:... --out ./agent --api-url https://api.example
```

The key is generated on this host. Only its public JWK and a proof of
possession are sent. `./agent` gets `did.json`, `card.json`,
`signing-key.env` (the private key, mode 0600) and `helix-agent.json`. With
Helix hosting the agent is active at once. With your own domain, publish
`did.json` and `card.json` where the output says. Helix reads the documents
from your domain and activates the agent only if they list the key you
registered. It checks in the background; to check at once, open the agent in
the console and choose "Check now" (or call `activateAgent()` from
`@helixid/sdk-js`). `--no-activate` skips the check `helix init` makes right
after enrolling. For a loopback test domain, set
`HELIX_OUTBOUND_DEVELOPMENT=1`.

### `helix custody take`

Moves a custodial agent, service or owner to self-custody. This is a key
rotation: the new key is generated here, both keys stay in the DID document
during the overlap, and the key Helix held is shredded.

```bash
helix custody take --did did:web:... --out ./agent --admin-key ...
```

Custodial subjects are labelled `custody: helix` and are not counted in
KYA-OS conformance claims. Their proofs still verify.

### `helix connect` (check a GitHub connection)

Checks a connection end to end, with no code, as the agent:

```bash
export HELIX_AGENT_DID=did:web:...   # the agent, from the console
export HELIX_API_KEY=...             # the agent's API key, from the console
helix connect github --repo acme/api --access read --app-user-id u_42
```

1. It asks Helix to connect the person's GitHub for that repository.
2. It prints the consent link, or "already connected" when an active
   connection already covers it (a second run asks the person for nothing).
3. It waits while the person approves on Helix and signs in at GitHub.
4. It gets a read-only token and makes one harmless GitHub call with it (it
   reads the repository's metadata). With `--access write` or `--with` the
   connection covers more, but the check still asks for a read-only token.
5. It prints success, or Helix's exact refusal with the console link that
   fixes it (for example the agent's Connectors section when its base visa
   lacks `github:repo:write`).

It never prints the token.

`--app-user-id` is your app's own id for the person. Helix doesn't create an
account for them, it only remembers which GitHub account they linked.
`--access write` asks for read and write; read and write also covers read.
GitHub connects through Helix's GitHub App: `--access` is the code (contents),
and every token also gets metadata (read).

`--with <list>` asks for more than the code in the same repository,
comma-separated:

| `--with` | Scope | What the agent can do |
|---|---|---|
| `pulls` | `pulls:write` | Open and update pull requests (`gh pr create`; pushing the branch needs `--access write`) |
| `issues` | `issues:write` | Open, edit and comment on issues |
| `issues:read` | `issues:read` | Read issues |
| `checks` | `checks:read` | See CI results (checks and commit statuses) |
| `workflows` | `workflows:write` | Change GitHub Actions workflow files (needs `--access write`) |

```bash
helix connect github --repo acme/api --access write --with pulls,checks --app-user-id u_42
```

Names are case-insensitive and repeats are dropped. `workflows` without
`--access write`, `issues` with `issues:read`, or anything not in the list
is refused before anything is sent. The agent's base visa must allow each one (the
owner ticks the same options on the agent's GitHub connector in the console).

When the person already has a connection that doesn't cover everything
asked (say write, and now pull requests too), Helix makes a new link for the
old access plus the new, and the command prints "Your current connection
does not cover: …; approve the new link (it replaces the old connection)".
When the person approves, the new connection replaces the old one; when
they don't, the old one stays.

Other options: `--label` (which of the person's GitHub accounts),
`--return-url` (one of the agent's allowed return URLs), `--timeout <seconds>`
(a whole number of seconds above 0, default 600; anything else is refused) and `--api-url` (default `HELIX_API_URL`, else
`https://api.helixid.dev`). An agent that holds its own key sets
`HELIX_SIGNING_KEY` in place of `HELIX_API_KEY`.

A link nobody finishes expires after 10 minutes, and any GitHub token it
picked up is revoked and deleted.

### `helix connections list` and `helix connections disconnect`

```bash
# The person's connections held by this agent (active, or still being linked)
helix connections list --app-user-id u_42 [--connector github]

# Disconnect: Helix revokes the person's grants and the GitHub tokens
helix connections disconnect --app-user-id u_42 --connector github [--label work]
helix connections disconnect --connection conn_123
```

## Environment variables

| Variable | Required | Purpose |
|---|---|---|
| `HELIX_WALLET_PASSPHRASE` | Wallet commands | Wallet encryption passphrase |
| `HELIX_AGENT_DID` | `connect`, `connections` | The agent's DID |
| `HELIX_API_KEY` | `connect`, `connections` | The agent's API key (Helix holds the agent's key) |
| `HELIX_SIGNING_KEY` | Instead of `HELIX_API_KEY` | The agent's own private key, when it holds it |
| `HELIX_API_URL` | No | Helix API base URL (`connect` and `connections` default to `https://api.helixid.dev`) |
