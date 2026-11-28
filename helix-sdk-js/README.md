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
(`HelixCustodialSigner`). There is no private key on your side:

```ts
import { HelixCustodialSigner, kyaos } from '@helixid/sdk-js';

const signer = new HelixCustodialSigner({
  did: process.env.AGENT_DID!,          // from the console, when you created the agent
  apiUrl: 'https://api.helixid.dev',
  apiKey: process.env.HELIX_API_KEY!,   // this agent's API key
});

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
only its public half is sent), then sign with `EnvSigner`. Nothing else
changes:

```ts
import { EnvSigner, kyaos } from '@helixid/sdk-js';

// Reads the private key from HELIX_SIGNING_KEY at each sign() call.
const signer = new EnvSigner({ did: process.env.AGENT_DID! });
const signed = await kyaos.withRequestProof(call, signer, { audience: process.env.TARGET_SERVICE! });
```

The service side is one line, `helixMcpGate` in
[`@helixid/mcp-middleware`](../mcp-middleware). It verifies each call
in-process and sends audit by itself.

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
proof and verify the same way. Consent is the user's own did:key signing the
root hop on Helix's consent page (`kyaos.consent`, story L3-H).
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
| `core/custody/` | KYA-OS story F-3: `HelixCustodialSigner` (the default: Helix holds the key and the agent signs through the API), `EnvSigner` (a key you hold), `helixInit` (own-key onboarding: the key is generated here, only the public JWK is sent), `activateAgent`, `changeToSelfCustody` (same `Signer` shape either way, so application code, such as a request proof from `kyaos.verifier.signRequestProof`, does not change), `HelixCustodyClient`. Custodial agents are labelled `custody: helix` and are not counted in KYA-OS conformance claims; their proofs still verify |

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
