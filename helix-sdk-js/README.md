# helix-sdk-js

TypeScript/JavaScript SDK for HelixID — `HelixClient`, local signing
primitives, DID/VC construction, and the KYA-OS request proof and local
verifier (`kyaos`).

## Install

```bash
npm install @helixid/sdk-js
```

A service that verifies calls also installs the gate:

```bash
npm install @helixid/mcp-middleware
```

Both packages are ESM (`"type": "module"`).

## Quick example

An agent signs every MCP request it sends. The proof is bound to that
request's body and to the service's DID, and lives 60 seconds at most.

By default Helix holds the agent's key, so the agent asks Helix to sign
(`HelixCustodialSigner`). There is no private key on your side. Set two
variables, both from the console when you created the agent:
`HELIX_AGENT_DID` and `HELIX_API_KEY` (this agent's API key).

```ts
import { HelixCustodialSigner, kyaos } from '@helixid/sdk-js';

// Reads HELIX_AGENT_DID and HELIX_API_KEY; signs at https://api.helixid.dev.
const signer = new HelixCustodialSigner();

const signed = await kyaos.withRequestProof(
  { name: 'search_books', arguments: { query: 'dune' } },
  signer,
  { audience: process.env.TARGET_SERVICE! }, // the service's DID
);

const reply = await fetch('https://your-server.example/mcp', {
  method: 'POST',
  headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
  body: JSON.stringify({ jsonrpc: '2.0', id: crypto.randomUUID(), ...signed }),
});
```

### If you hold your own key

Create the agent with `helix init` (the key is generated on your machine and
only its public half is sent). It writes `signing-key.env` with two
variables, `HELIX_AGENT_DID` and `HELIX_SIGNING_KEY`; keep that file secret
and load it where the agent runs. Then sign with `EnvSigner`. Nothing else
changes:

```ts
import { EnvSigner, kyaos } from '@helixid/sdk-js';

// Reads HELIX_AGENT_DID and HELIX_SIGNING_KEY, and finds the key's id in the agent's DID document.
const signer = await EnvSigner.fromEnv();
const signed = await kyaos.withRequestProof(call, signer, { audience: process.env.TARGET_SERVICE! });
```

The service side is one line, `helixMcpGate` in
[`@helixid/mcp-middleware`](../mcp-middleware). It verifies each call
in-process and sends audit by itself.

### Agents written in code: the signing transport

With the official MCP client, connect through `helixTransport` and write
nothing else for HelixID:

```ts
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { helixTransport } from '@helixid/sdk-js';

const client = new Client({ name: 'travel-agent', version: '1.0.0' });
await client.connect(helixTransport('https://orders.example/mcp'));
const result = await client.callTool({ name: 'lookup_order', arguments: { orderId: 'o-1' } });
```

- The agent's identity comes from the environment: `HELIX_AGENT_DID` with
  `HELIX_SIGNING_KEY` or `HELIX_API_KEY`.
- The service's DID is read from its `/.well-known/mcp`, which
  `helixMcpGate` serves. There is no `TARGET_SERVICE` to set.
- When the service says it signs its answers, each answer is checked. An
  answer whose signature does not hold is an error, never handed to your
  code.
- When the service needs a user's consent, the call returns a normal tool
  result asking the user to open the link and approve, then ask again. A
  chat agent's model shows it. The next call carries the grant.

Frameworks that only take a URL cannot use it: they never hand over a
transport.

### Acting for a user

When a service needs the user's consent it answers the call with a link to
Helix's consent page. The user chooses there how long to allow the agent
for, and signs one grant with their own key. `callWithConsent` runs that
whole loop: it checks the service's signature on the answer, hands you the
link, waits for the user, and sends the call again with the grant.

```ts
const send = async (request) => {
  const reply = await fetch('https://your-server.example/mcp', {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: crypto.randomUUID(), ...request }),
  });
  if (!reply.ok) throw Object.assign(new Error(`refused: ${reply.status}`), { status: reply.status });
  return (await reply.json()).result;
};

const result = await kyaos.consent.callWithConsent(
  { name: 'place_order', arguments: { item: 'tea' } },
  {
    signer,
    serviceDid: process.env.TARGET_SERVICE!,
    send,
    resolveDid,                                    // resolves the service's DID document
    appUserId: 'u_42',                             // your app's own id for the person: required once the service asks for consent
    onAuthorizationRequired: ({ authorizationUrl }) => console.log(`Open ${authorizationUrl} to allow this`),
  },
);
```

There is no chain file to create or keep. The grant is held in memory per
user and service, and filed at Helix under `appUserId` when the agent picks it
up. After a restart the SDK reads it back from Helix, under that label, the
first time the service asks. Calls a service accepts without consent need no
`appUserId`; once a service asks for user consent, a call without one throws
`ConsentFlowError` with reason `for_user_required`. A grant is never renewed: when it ends, or the user
withdraws it, the user is asked again. Pass `waitForUser: false` to get
`{ status: 'authorization_required', authorizationUrl }` back at once; the
next call picks the grant up after the user approved.

## Connect GitHub

An agent can get a user's GitHub token through Helix, for the repositories
the user allowed.

**What you need.** Only an agent. You don't need a service of your own, a
service API key or a request-proof gate. The agent's base visa must carry
`github:repo:read`, `github:repo:write` or both:

- `repo:read:owner/repo` is covered by either one.
- `repo:write:owner/repo` needs `github:repo:write`.

GitHub connects through Helix's GitHub App, the `github-app` connector, with
the permissions contents (read and write) and metadata (read). Every token is
narrowed to the repositories and access the user allowed.

**Environment.** `HELIX_AGENT_DID` and `HELIX_API_KEY` (Helix holds the
agent's key), both from the console.

**Who the user is.** `appUserId` is your app's own id for the person. Helix
doesn't create an account for them, it only remembers which GitHub account
they linked. A connection is that link: one person, through your agent, to
one GitHub account, with the access they approved. (`userRef`, its earlier
name, still works. The SDK signs `userRef` with the same value next to
`appUserId`, so a Helix server from before `appUserId` reads the user too.)

```ts
import { HelixCustodialSigner, kyaos } from '@helixid/sdk-js';

// Reads HELIX_AGENT_DID and HELIX_API_KEY.
const signer = new HelixCustodialSigner();
const connections = kyaos.connections.createConnectionsClient({ helixUrl: 'https://api.helixid.dev', signer });
const appUserId = 'u_42'; // your app's own id for the person
const scope = kyaos.connections.repoScope('read', 'octo-org/website');

// 1. Ask. Helix answers with a link for the user, or says they are already connected.
const started = await connections.connect({ connector: 'github-app', scopes: [scope], appUserId });
if (started.outcome === 'already_connected') console.log('Already connected');
else console.log(`Open ${started.authorizationUrl} to connect your GitHub`);

// 2. Wait while the user approves, signs in at GitHub and installs Helix's GitHub App on the repository.
//    Already connected, it returns at once.
const connection = await connections.waitUntilActive(started);

// 3. Get a token each time you need one, naming its scope. Don't store it.
const { accessToken } = await connections.getToken({ connection: connection.id }, { scope: [scope] });

// 4. Use it. GitHub refuses anything outside octo-org/website, read only.
const readme = await fetch('https://api.github.com/repos/octo-org/website/readme', {
  headers: { authorization: `Bearer ${accessToken}`, accept: 'application/vnd.github.raw' },
});
```

**A token names its scope.** `getToken` needs `scope` (for example
`[repoScope('read', 'acme/api')]`). Without one it throws
`ConnectionFlowError` with reason `scope_required` ("Name the scope, e.g.
repo:read:owner/repo") and sends nothing; Helix refuses a token request
without a scope too.

**What `connect` answers.** `outcome` is one of:

- `link_created`: a new link. Show `authorizationUrl` to the user.
- `link_reused`: a link for the same request (connector, user, label, scopes
  and return URL) is still waiting. You get the same `authorizationUrl` again,
  so asking twice never sends the user two links.
- `already_connected`: an active connection already covers everything you
  asked. There is no link and nothing for the user to do.

A link nobody finishes expires after 10 minutes. Any GitHub token it picked
up on the way is revoked at GitHub and deleted.

**Read and write also covers read.** A connection the user approved for read
and write serves read requests too. A read request gets a read-only token.

**Return URL.** Pass `returnUrl` to `connect` to send the user back to your
app after they approve or decline, with `?connection=<id>&status=active` (or
`denied`). It must be one of the agent's allowed return URLs, which the
owner lists in the console on the agent's page. Confirm with
`connections.status(id)`: don't trust the query string. Without one, poll
with `waitUntilActive`.

**Refusals.** A refusal is a `ConnectionFlowError` with Helix's code in
`helixCode`. When the agent's owner can fix it in the console, `fixUrl` links
there: a missing scope goes to the agent's Connectors section, a revoked
agent to the agent's page, a revoked connection to Linked accounts, and an
unverified email to the verify page.

A request the agent's signer could not sign is a `ConnectionFlowError` too,
and nothing is sent. With a Helix-held key, when Helix refuses to sign (a
wrong API key, say), the reason is `connection_refused` and `helixCode` is
the signing API's code, such as `ACCESS_TOKEN_INVALID`. Any other signing
failure, for example Helix not answering, is reason `signing_failed`. The
chat tools return both to the model as `{ ok: false, ... }`.

```ts
try {
  await connections.getToken({ connection: connection.id }, { scope: [scope] });
} catch (error) {
  if (!(error instanceof kyaos.connections.ConnectionFlowError)) throw error;
  console.error(`Helix refused: ${error.message} (${error.helixCode ?? error.reason})`);
  if (error.fixUrl) console.error(`Fix it here: ${error.fixUrl}`);
}
```

### Use the token with `git` and `gh`

Get one token per action, and never reuse it.

- `git`: pass the token as a per-command HTTP header, never in the remote URL
  or `.git/config`.
- `gh`: pass it as `GH_TOKEN`.
- The GitHub API: send `Authorization: Bearer <token>`.

`kyaos.connections.gitEnv(token)` returns the environment for both: a
per-command `http.https://github.com/.extraheader` through
`GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_0` / `GIT_CONFIG_VALUE_0`, and
`GH_TOKEN`. Merge it over your own environment for one command. It sets
`GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_0` and `GIT_CONFIG_VALUE_0`, so if your
environment already passes git config through those variables, the merge
replaces them.

```ts
import { execFileSync } from 'node:child_process';

const { accessToken } = await connections.getToken({ connection: connection.id }, { scope: [scope] });
const env = { ...process.env, ...kyaos.connections.gitEnv(accessToken) };
execFileSync('git', ['clone', 'https://github.com/octo-org/website.git'], { env, stdio: 'inherit' });
execFileSync('gh', ['pr', 'list', '--repo', 'octo-org/website'], { env, stdio: 'inherit' });
```

A runnable starter (under 50 lines) is in
[`examples/connect-github`](https://github.com/helixid/helix-sdk-js/tree/main/examples/connect-github).

**Chat agents.** `kyaos.connections.tools(connections, { appUserId })` gives
three ready-made tools for the agent's model: `list_connections`,
`disconnect_connection` and `request_connection`. With them, a user can say
"connect my GitHub for acme/api" or "disconnect my GitHub". A refusal comes
back to the model as `{ ok: false, error, message, fixUrl? }`.

`request_connection` takes `{ repository: 'owner/repo', access: 'read' | 'write' }`
and calls `connect` for the `github-app` connector. It answers with the link
for the user, or with "already connected". It never returns a token:

```ts
{ ok: true, status: 'link', authorizationUrl, expiresAt, connectionId } // link_created or link_reused
{ ok: true, status: 'already_connected', connectionId }
```

Its description tells the model to show the link to the user and wait for
them, and that `already_connected` means carry on.

**From the command line.** `helix connect github --repo acme/api --access read --app-user-id u_42`
(in `@helixid/cli`) checks a connection end to end with no code. It prints
the link or "already connected", waits for the user, makes one harmless
GitHub call with a read-only token (also for `--access write`), and prints success or Helix's refusal with its fix
link. It never prints the token. `helix connections list` and
`helix connections disconnect` do the rest.

More in [Connections](https://docs.helixid.dev/concepts/connections).

### Document size limit

Documents that come from outside (Entity Cards, credentials, status lists,
JWTs and JWS, audit events) are refused for their size alone before they are
validated. The limit is 1 MiB by default: a hosted card is about 3 KB and a
status list about 1 KB. Change it for the process with
`setMaxDocumentBytes(bytes)`; `kyaos.verifier.createStatusListFetcher` and
the status list readers also take `maxDocumentBytes`.

When the SDK fetches a document itself (the status list fetcher, Entity Cards
and DID documents), it measures the raw body before parsing it: a declared
`content-length` over the limit is refused before the body is read, and a
body is read only up to the limit. A fetch you pass in that answers with
`text()` or a streamed `body`, as `fetch` does, is measured the same way; one
with only `json()` is measured once parsed.

## Upgrading to 4.0.0

4.0.0 goes with the GitHub connection work and needs a Helix server with it.
What changes for existing code:

- `kyaos.connections.getToken(target, { scope })`: `scope` is required. A
  call without it throws `scope_required` and sends nothing. Name the scope
  the action needs, e.g. `{ scope: [repoScope('read', 'acme/api')] }`.
- `getToken` throws `connection_refused` (HTTP 502) when Helix answers with no
  access token, where it returned an `accessToken` of `undefined`.
- `connect` answers by `outcome` (`link_created`, `link_reused`,
  `already_connected`); `already_connected` has no `authorizationUrl`.
- `appUserId` replaces `userRef` and `forUser` (both still work as aliases).
- `kyaos.connections.tools` returns a third tool, `request_connection`, after
  `list_connections` and `disconnect_connection`.
- The `github` entry is gone from `CONNECTOR_RESOURCES`: GitHub is
  `github-app`.
- zod 4 instead of zod 3: the zod schemas the package exports are zod 4
  schemas.

## Architecture

Follows the **SDK-API-only** design:
every SDK, in every language, depends only on the HelixID API — never on a
shared "core" package — except for private-key operations that must stay
local: keygen, sign and canonical-hash. Delegation-VC construction and the
DID/VC lifecycle are API calls made through `HelixClient`; a service
verifies a call in-process, with the local verifier.

**Where an agent's key lives is a choice.** By default Helix holds it and
hosts the agent's DID document; the agent signs through
`HelixCustodialSigner`. Or the agent holds its own key (`helix init`,
`EnvSigner`) and can host its own DID document. Both sign the same request
proof and verify the same way. Consent is the user's own did:key signing one
grant on Helix's consent page, for as long as the user chooses there
(`kyaos.consent`).
`AgentWallet` is for an issuer's own key material only.

## Modules

| Module | Purpose |
|---|---|
| `client/` | `HelixClient` — the main public API surface: onboarding, delegation, DID/VC lifecycle |
| `core/` | Local-signing primitives (keygen, sign, canonical-hash, Ed25519 proof, JWT) plus the DID/VC schemas and types shared across the package |
| `wallet/` | `AgentWallet` — encrypted local key/DID/VC storage, for issuer/SP key material, not agent onboarding |
| `resolver/` | `HelixDidResolver` — DID resolution via the API |
| `session/` | `SessionManager` — session-token issuance/verification |
| `http/` | `HttpAdapter` — internal HTTP client |
| `audit/` | Typed audit events, the trail that emits them, and delivery to the recorder (`POST /v1/audit/submissions`): a failed write is a warning by default (`best-effort`); `required` fails closed |
| `core/kyaos/verifier/` | `kyaos.verifier.verify(input, seams, options)` — the local verifier (story F-2): a KYA-OS request proof plus its carried delegation chain, verified in-process from public DID documents, status lists and the agent's card through injected seams, never a Helix database. Mirrored by `helix_sdk.verifier` in helix-sdk-py |
| `core/kyaos/request-proof.ts` | `kyaos.mintRequestProof(call, signer, {audience, cnfJkt?})`, `kyaos.requestHashContentDigest(call)` (`sha-256=:<b64>:`), `kyaos.attachChain(hops)` and `kyaos.withRequestProof(call, signer, options)` — the per-request holder-of-key proof (story C-C): every tool call carries an `org.kya-os/proof.v1` signed by the agent's own Signer at `_meta["org.kya-os/request-proof"]`, with its delegation chain at `_meta["org.kya-os/delegation-chain"]`. The Helix VP is gone: no `VPBuilder`, `signVP()`, `verifyVP()` or X-Helix-VP carrier |
| `core/kyaos/conformance/` | `kyaos.conformance.HelixConformanceAdapter` — the KYA-OS `ConformanceAdapter` and a runner for the vendored vector categories |
| `core/custody/` | KYA-OS story F-3: `HelixCustodialSigner` (the default: Helix holds the key and the agent signs through the API), `EnvSigner` (a key you hold), `helixInit` (own-key onboarding: the key is generated here, only the public JWK is sent), `activateAgent` (own hosting: asks Helix to check the published documents and activate the agent, the same check as the console's "Check now"), `changeToSelfCustody` (same `Signer` shape either way, so application code, such as a request proof from `kyaos.verifier.signRequestProof`, does not change), `HelixCustodyClient`. Custodial agents are labelled `custody: helix` and are not counted in KYA-OS conformance claims; their proofs still verify |

`HelixClient` is the primary entry point for the API-backed flows
(onboarding, delegation, DID/VC lifecycle), but the package also exports
`AgentWallet`, `generateKeyPair`, and the
other local-signing primitives directly for callers that need them — see
`src/index.ts` for the full public surface.

## Scripts

```bash
npm run build          # Compile TypeScript
npm run test           # Run tests with coverage
npm run test:security  # Run security tests
npm run lint           # ESLint
npm run typecheck      # Type-check without emitting
```
