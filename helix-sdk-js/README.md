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
    forUser: 'ada',                                // your own label for the user: required once the service asks for consent
    onAuthorizationRequired: ({ authorizationUrl }) => console.log(`Open ${authorizationUrl} to allow this`),
  },
);
```

There is no chain file to create or keep. The grant is held in memory per
user and service, and filed at Helix under `forUser` when the agent picks it
up. After a restart the SDK reads it back from Helix, under that label, the
first time the service asks. Calls a service accepts without consent need no
`forUser`; once a service asks for user consent, a call without one throws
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

The hosted connector is `github-app` (Helix's GitHub App). It is the only
connector the hosted service runs.

**Environment.** `HELIX_AGENT_DID` and `HELIX_API_KEY` (Helix holds the
agent's key), both from the console.

```ts
import { HelixCustodialSigner, kyaos } from '@helixid/sdk-js';

// Reads HELIX_AGENT_DID and HELIX_API_KEY.
const signer = new HelixCustodialSigner();
const connections = kyaos.connections.createConnectionsClient({ helixUrl: 'https://api.helixid.dev', signer });
const userRef = 'user-42'; // your own id for the user
const scope = kyaos.connections.repoScope('read', 'octo-org/website');

// 1. Ask. Helix answers with a link for the user.
const { connection, authorizationUrl } = await connections.connect({ connector: 'github-app', scopes: [scope], userRef });
console.log(`Open ${authorizationUrl} to connect your GitHub`);

// 2. Wait while the user approves, signs in at GitHub and installs Helix's GitHub App on the repository.
await connections.waitUntilActive(connection.id);

// 3. Get a token each time you need one. Don't store it.
const { accessToken } = await connections.getToken({ connector: 'github-app', userRef }, { scope: [scope] });

// 4. Use it. GitHub refuses anything outside octo-org/website, read only.
const readme = await fetch('https://api.github.com/repos/octo-org/website/readme', {
  headers: { authorization: `Bearer ${accessToken}`, accept: 'application/vnd.github.raw' },
});
```

**Chat agents.** `kyaos.connections.tools(connections, { userRef })` gives
two ready-made tools for the agent's model: `list_connections` and
`disconnect_connection`. With them, a user can say "disconnect my GitHub".

More in [Connections](https://docs.helixid.dev/concepts/connections).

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
