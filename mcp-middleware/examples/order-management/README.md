# Order Management: a HelixID-protected MCP server

A small MCP server with two tools behind `@helixid/mcp-middleware`:

| Tool | Scope | What it does |
|---|---|---|
| `lookup_order` | `orders:read` | Returns an order by id |
| `refund_order` | `orders:admin` | Refunds an order in full (destructive) |

Any other tool name is denied before it runs. Callers come through either door:

- **KYA-OS agents**: a request proof in MCP `params._meta["org.kya-os/request-proof"]` and its delegation chain in
  `params._meta["org.kya-os/delegation-chain"]`, verified in-process (story F-2): the Helix API is never on the request path.
- **Standard MCP OAuth 2.1 clients**: `Authorization: Bearer <token>`, discovered through the RFC 9728 metadata at
  `/.well-known/oauth-protected-resource/mcp`.

Every decision about an identified caller can be written to the HelixID audit log (`AUTHZ_GRANTED` / `AUTHZ_DENIED`)
and appears in the Operator Console.

## 5-minute quickstart (no accounts, no authorization server)

From the `helix-sdk-js` checkout:

```bash
pnpm install
pnpm --filter @helixid/example-mcp-order-management... build
pnpm --filter @helixid/example-mcp-order-management demo
```

`DEMO_MODE=1` accepts two fixed bearer tokens, `demo-reader` (`orders:read`) and `demo-admin` (`orders:read`,
`orders:admin`), and only on a loopback address. In another terminal:

```bash
MCP=http://localhost:3700/mcp
H=(-H 'content-type: application/json' -H 'accept: application/json, text/event-stream')

# No credentials: 401, with WWW-Authenticate pointing at the metadata
curl -i "${H[@]}" $MCP -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup_order","arguments":{"orderId":"ORD-1001"}}}'

# A reader can look up an order...
curl "${H[@]}" -H 'authorization: Bearer demo-reader' $MCP -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lookup_order","arguments":{"orderId":"ORD-1001"}}}'

# ...but not refund it: 403 insufficient_scope
curl -i "${H[@]}" -H 'authorization: Bearer demo-reader' $MCP -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"refund_order","arguments":{"orderId":"ORD-1001","reason":"damaged"}}}'

# An admin can
curl "${H[@]}" -H 'authorization: Bearer demo-admin' $MCP -d '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"refund_order","arguments":{"orderId":"ORD-1001","reason":"damaged"}}}'
```

Orders live in memory (`ORD-1001`, `ORD-1002`) and reset on restart.

## With HelixID: KYA-OS agents, verified locally

Set `SERVICE_DID` to this server's DID and every tool call that carries a request proof is verified in-process
(`createLocalVerifier` from `@helixid/mcp-middleware`): the proof's signature, audience (`SERVICE_DID`), request hash,
lifetime and nonce; the carried chain's length (bounded before any entry is parsed), each hop's `eddsa-jcs-2022` proof by
its own issuer, attenuation and status; the agent's Entity Card and its capability attestations. Only public DID
documents, status lists and cards are fetched (https only), so calls are authorised with the Helix API unreachable.

```bash
SERVICE_DID=did:web:orders.example pnpm --filter @helixid/example-mcp-order-management start
```

- A caller's scopes are its verified attestations, intersected with the leaf hop's `allowedAction` and the tool scopes
  here (`orders:read`, `orders:admin`). A refused proof answers 401 with the verifier's reason codes.
- `KYAOS_TRUSTED_ISSUERS` (default `*`), `KYAOS_TRUSTED_ROOTS`, `KYAOS_MAX_CHAIN_LENGTH` (default 10) and
  `KYAOS_CARDS_FILE` (agent DID to Entity Card, read before the card is fetched) tune the verifier;
  `KYAOS_ALLOW_LOOPBACK_HTTP=1` reads loopback documents over http in development.
- Status lists (story L3-C): each list's proof is verified before a bit is read, and an unreachable, unsigned, badly
  signed, wrong-purpose or out-of-range list reads as revoked. Lists and verdicts are cached (`KYAOS_STATUS_CACHE_TTL`,
  in Redis with `KYAOS_REDIS_URL`); `KYAOS_REVOCATION_EVENTS_URL` + `KYAOS_SIGNAL_ISSUERS` drop a cached verdict the moment
  Helix signals the revocation.
- The agent's own revocation (SPEC-ENTITY-CARD §10.3): a HelixID-hosted agent's card names its identity credential's
  status entry, on the Helix issuer's list. That list counts only when its signer keeps the URL, which by default is
  the card's DID, so bind it to the Helix issuer, or every such agent is refused (`status_list_mismatch`). Bind the
  exact URL, not the origin (other lists there are their own issuers'):
  `KYAOS_STATUS_LIST_ISSUERS='{"did:web:api.helixid.dev":["https://api.helixid.dev/v1/status-list/helix-status-list-1"]}'`.
  A revoked agent is then refused with `status_revoked`.
- Every tool demands Card level L3 by default (story C-C): a verified request proof, every capability on the
  agent's card attested, status read live. `KYAOS_MINIMUM_LEVEL`, `KYAOS_TOOL_LEVELS` (`lookup_order=L2`) and
  `KYAOS_L3_MINUS_SATISFIES_L3=0` change that; a call below a tool's minimum answers 401 with `derivedLevel`
  and `requiredLevel`. The handshake tool accepts any verified level.
- `HELIX_API_KEY` (this service's key) turns on audit (`POST /v1/audit/submissions`); nothing else talks to the API.
  Audit goes to `https://api.helixid.dev`, and also to `HELIX_API_URL` when that is set to another address.
  For a local run set `DEFAULT_HELIX_API_URL` to your local server, so nothing is sent to the hosted API.
  At startup the server prints `HelixID: audit OK`, or the exact reason it is not. A failed audit write is a warning; the tool call still runs.

## With a real authorization server

Drop `DEMO_MODE` and name the authorization server. Its issuer URL is enough: the keys are read from its metadata.
Access tokens must be JWTs whose `aud` is this server's `MCP_RESOURCE` (default `http://localhost:3700/mcp`):

```bash
OAUTH_ISSUER=https://as.example.com pnpm --filter @helixid/example-mcp-order-management start
```

For an authorization server that issues opaque tokens, add this server's client credentials there; tokens are then
checked by introspection (RFC 7662):

```bash
OAUTH_ISSUER=https://as.example.com OAUTH_CLIENT_ID=orders-mcp OAUTH_CLIENT_SECRET=... \
pnpm --filter @helixid/example-mcp-order-management start
```

Agents from different providers can share the server: list every trusted tenant in `OAUTH_ISSUERS`. Common providers
have presets that need only what names your tenant; anything else is `{ "issuer": ... }`. Tokens are routed to their
issuer by `iss`; an issuer not in the list is refused.

```bash
OAUTH_ISSUERS='[
  {"provider":"entra","tenantId":"<directory id>","audience":"<API application id>"},
  {"provider":"auth0","domain":"tenant.us.auth0.com"},
  {"provider":"okta","domain":"dev-1.okta.com","introspection":{"clientId":"orders-mcp","clientSecret":"..."}},
  {"provider":"keycloak","baseUrl":"https://id.example.com","realm":"shop"},
  {"issuer":"https://as.example.com"}
]' pnpm --filter @helixid/example-mcp-order-management start
```

There is no built-in "trust Auth0" or "trust Okta": every customer of those providers has their own tenant, and the one
you trust has to be yours.

For credentials no standard describes (your own API keys presented as bearers), use a `validateOAuthToken` callback
(see `DEMO_MODE` in `src/main.ts`).

## Three ways in: HelixID OAuth, your own keys, and tools for verified agents only

MCP clients with no SDK can connect as verified agents through HelixID's OAuth authorization server. Register this
server at your Helix API as an OAuth resource (`POST /v1/oauth/resources`: the resource `MCP_RESOURCE`, this service's
DID, its scopes, and `http://localhost:3700/oauth/login` as the `loginUrl`), then:

```bash
SERVICE_DID=did:web:orders.example SERVICE_SIGNING_KEY=<hex> \
HELIX_OAUTH_URL=http://localhost:3000 HELIX_OAUTH_LOGIN_USERS=ada:ada-password \
LEGACY_API_KEYS='{"demo-legacy-key-0123456789":{"principal":"acme","scopes":["orders:read","orders:admin"]}}' \
CREDENTIALS_REQUIRED_TOOLS=refund_order \
pnpm --filter @helixid/example-mcp-order-management start
```

- `HELIX_OAUTH_URL`: Helix tokens are accepted for `MCP_RESOURCE`, and the RFC 9728 metadata names HelixID as the
  authorization server. An MCP client that gets a 401 follows it: metadata → HelixID → client registration → the
  browser to `/oauth/login` here (`HELIX_OAUTH_LOGIN_USERS` are its demo accounts) → HelixID's consent page → a token.
  There is no default: set it to your local server for development.
- `LEGACY_API_KEYS`: this service's own keys, sent in `x-api-key` (or `LEGACY_API_KEY_HEADER`). They keep working while
  clients move over; only their sha256 digests are kept.
- `CREDENTIALS_REQUIRED_TOOLS=refund_order`: the legacy key can still look an order up, but a refund needs a verified
  agent (KYA-OS or HelixID OAuth):

```bash
curl -s -X POST localhost:3700/mcp -H 'content-type: application/json' -H 'x-api-key: demo-legacy-key-0123456789' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"refund_order","arguments":{"orderId":"ORD-1001","reason":"damaged"}}}'
# 401, WWW-Authenticate: Bearer error="insufficient_user_authentication", ...
# {"error":"insufficient_user_authentication","error_description":"...","upgrade":{"message":"...","authorization_servers":["http://localhost:3000"]}}
```

Every decision is audited with how the caller got in (`auth:legacy`, `auth:helix-oauth`, ...), which HelixID's account
audit view counts as key-based and verified calls.

## How it is wired (`src/app.ts`)

The gate is `@helixid/mcp-middleware`'s one-line `helixMcpGate`, in front of the MCP transport:

```ts
const gate = helixMcpGate({ resource, resourceName, authorizationServers, ...auth, toolScopes, audit, kyaos });
createServer((req, res) => gate(req, res, () => handleMcp(req, res)));
```

1. The gate serves the RFC 9728 metadata, parses the JSON-RPC body and passes every request through the guard.
2. On failure it answers 401 / 400 / 403 with `WWW-Authenticate` (503 with `Retry-After` when an authorization server is
   down). A real HTTP 401 is what makes an MCP OAuth client start discovery; a tool-level error would not.
3. Otherwise `handleMcp` hands `req.helixMcp.body` to a stateless `StreamableHTTPServerTransport`. Each tool is
   registered through `req.helixMcp.wrapTool`, so it runs in the caller's delegation context, audited, with its KYA-OS
   response proof signed.

Every request goes through the guard, which decides: `initialize`, `notifications/initialized` and `tools/list` are open
(the middleware's default open list, so clients can see what is offered); every other method needs a verified caller, and
the middleware audits each refusal itself. The `_kyaos_handshake` tool is open to anonymous agents, so a handshake without
a credential is not sent to the guard. A KYA-OS proof is verified once per call, over the JSON-RPC request as
received. The tools themselves (`src/orders.ts`) contain no auth code.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `PORT`, `HOST` | `3700`, `127.0.0.1` | Listen address |
| `MCP_RESOURCE` | `http://localhost:$PORT/mcp` | Public URL of the MCP endpoint; the OAuth audience |
| `HELIX_API_KEY` | none | This service's API key; turns audit on |
| `HELIX_API_URL` | none | A second HelixID API the audit is also written to (a self-hosted server) |
| `DEFAULT_HELIX_API_URL` | `https://api.helixid.dev` | Replaces the first audit address, for local testing |
| `SERVICE_DID` | none | This server's DID: turns on in-process KYA-OS verification (proof audience and chain resource) |
| `KYAOS_TRUSTED_ISSUERS`, `KYAOS_TRUSTED_ROOTS` | `*`, any | Attestation issuers and root-hop issuers the verifier trusts (comma-separated DIDs) |
| `KYAOS_MAX_CHAIN_LENGTH` | `10` | Longest carried chain read |
| `KYAOS_CARDS_FILE` | none | JSON map of agent DID to Entity Card |
| `KYAOS_STATUS_CACHE_TTL` | `300` | Seconds a status list or verdict is cached (story L3-C), for tools at L2 or below; a cached read is not fresh (Card L3 → L2). A tool that demands L3 reads its lists live every call |
| `KYAOS_HIGH_PRIVILEGE_SCOPES`, `KYAOS_HIGH_PRIVILEGE_TTL` | none, `60` | Scopes whose reads are cached at most that long (≤ 60 s) |
| `KYAOS_MAX_STALE_SECONDS` | `60` | How long a list read inside its window may be served past its `validUntil` from the cache |
| `KYAOS_STATUS_LIST_ISSUERS` | none | JSON: issuer DID to the status-list URLs or `https:` origins it keeps. Against HelixID, bind the Helix issuer to its own list's exact URL (see below) |
| `KYAOS_SIGNAL_ISSUERS` | none | DIDs whose revocation SETs are honoured (the Helix issuer) |
| `KYAOS_REVOCATION_EVENTS_URL` | none | Helix's `/v1/events/revocations`: one SSE connection, reconnecting |
| `KYAOS_REVOCATION_WEBHOOK_PATH` | none | A path here that receives pushed SETs (RFC 8935) |
| `KYAOS_REDIS_URL` | none | The status cache's Redis, shared by every instance (and the replay store's when `KYAOS_NONCE_STORE=redis`) |
| `KYAOS_VERIFICATION_LOG` | off | `1`: each verification and signal as one JSON line on stdout; a path: appended there |
| `KYAOS_MINIMUM_LEVEL` | `L3` | Card level every tool demands (story C-C): `L1`, `L2` or `L3` |
| `KYAOS_TOOL_LEVELS` | none | Per-tool minimums, `tool=level,...`; `lookup_order=L2` accepts a chain without a proof there |
| `KYAOS_L3_MINUS_SATISFIES_L3` | `1` | `0` refuses L3-minus (no token `cnf` to fuse) for L3 tools |
| `OAUTH_ISSUER` | none | One authorization server; its keys are read from its metadata |
| `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET` | none | With `OAUTH_ISSUER`: check tokens by RFC 7662 introspection (opaque tokens) |
| `OAUTH_JWKS_URI`, `OAUTH_INTROSPECTION_URL` | from metadata | Give the endpoints explicitly and skip discovery |
| `OAUTH_ISSUERS` | none | JSON array of trusted tenants: provider presets (`entra`, `auth0`, `okta`, `keycloak`) or `{ issuer, ... }` |
| `HELIX_OAUTH_URL` | none | The Helix API this server is registered with as an OAuth resource: its tokens are accepted, and it is advertised as the authorization server |
| `HELIX_OAUTH_LOGIN_USERS` | none | `name:password,...`: the demo accounts `/oauth/login` signs in (needs `SERVICE_DID`, `SERVICE_SIGNING_KEY`); `HELIX_OAUTH_SERVICE_NAME` brands the page |
| `LEGACY_API_KEYS` | none | JSON: key (16+ characters) to `{ principal, scopes?, label? }`, this service's own keys |
| `LEGACY_API_KEY_HEADER` | `x-api-key` | Where the keys come; `authorization` takes `Authorization` values |
| `CREDENTIALS_REQUIRED_TOOLS` | none | Tools only verified agents (KYA-OS, HelixID OAuth) may call, comma-separated, or `*` |
| `UPGRADE_MESSAGE`, `UPGRADE_URL` | built-in message | What a refused legacy or third-party OAuth caller is told |
| `DEMO_MODE` | off | `1` accepts `demo-reader` / `demo-admin`; loopback only |
| `WELL_KNOWN_MCP` | on | KYA-OS discovery at `/.well-known/mcp`; `0` answers 404, `1` makes an unusable `SERVICE_DID` a startup error |
| `STATUS_LIST_CREDENTIAL` | none | URL of this server's status list credential, advertised in the discovery document |

## Calling another service on the agent's behalf (story L3-D)

`KYAOS_DOWNSTREAM_URL` (with `SERVICE_DID` and `SERVICE_SIGNING_KEY`) adds `forward_lookup_order` (`orders:read`): it asks another order service's `lookup_order` for the order, through the middleware's `withDelegation` / `with_delegation`, which forwards the chain the agent presented here (`KYA-OS-Delegation-Credential`), a delegation proof this server signs for the target host (`KYA-OS-Delegation-Proof`, 60 s), the agent DID and the session id; `KYAOS_DELEGATION_ADVISORY=1` adds the advisory chain and scope headers. Each attachment is audited: `delegation.outbound_attached` on the typed trail, and a `outbound-delegation` line in `KYAOS_VERIFICATION_LOG`.

The receiving sample accepts such calls from the services in `KYAOS_FORWARDERS` (`*`, the default, or DIDs; `none` for no forwarder) for chains that target them, and always for chains that target itself. `KYAOS_DELEGATION_AUDIENCE` is its host as forwarders name it (default the host of a did:web `SERVICE_DID`). A forwarded call carries no request proof of the agent's, so it comes to at most Card L2: lower the receiving tool's level (`KYAOS_TOOL_LEVELS=lookup_order=L2`). A revocation signal drops the cached verdict of a forwarded chain at once.

## KYA-OS session and response proof (story L2-A)

Set `SERVICE_SIGNING_KEY` (the Ed25519 private key, hex, that `SERVICE_DID`'s document lists as `key-1`) and the server registers the `_kyaos_handshake` tool, opens sessions and signs a detached proof into `_meta["org.kya-os/response-proof"]` on every tool call outcome (a refusal carries its `denied` proof in the 400/401/403 body). Optional: `KYAOS_PUBLIC_ORIGIN` (default: the origin of `MCP_RESOURCE`), `KYAOS_CLOCK_SKEW_SECONDS` (30 to 600, default 120), `KYAOS_SESSIONS=0`, and `KYAOS_SESSION_TTL_MINUTES` (default 30). The replay store is chosen by `KYAOS_NONCE_STORE` (`memory`, the default, covers this instance only; `redis` or `dynamo` is shared by every instance), which `@helixid/mcp-middleware` reads itself: see `.env.example` and the middleware README. `redis` needs the `ioredis` package, `dynamo` needs `@aws-sdk/client-dynamodb` and `@aws-sdk/lib-dynamodb`; a missing one stops the server at startup.

```bash
SERVICE_DID=did:web:orders.example SERVICE_SIGNING_KEY=<hex> DEMO_MODE=1 pnpm start
# handshake
curl -s localhost:3700/mcp -H 'content-type: application/json' -H 'accept: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"_kyaos_handshake","arguments":{"nonce":"k7Hy9mNpQrStUvWxYz01Aa","audience":"did:web:orders.example","timestamp":'$(date +%s)'}}}'
# a call in that session: the result carries the proof
curl -s localhost:3700/mcp -H 'authorization: Bearer demo-reader' -H 'content-type: application/json' -H 'accept: application/json' -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lookup_order","arguments":{"orderId":"ORD-1001","_kyaos_session":"kyaos_<from the handshake>"}}}'
```

## KYA-OS `needs_authorization` and resume (story L3-E)

Set `KYAOS_AUTHORIZATION_URL` (the consent page) and a caller whose scopes do not cover a tool gets the signed `needs_authorization` challenge as the call's result instead of a 403, with a resume token bound to the agent, tool and scopes (`KYAOS_RESUME_TTL_SECONDS`, default 600; the token store follows `KYAOS_NONCE_STORE`: Redis on `KYAOS_REDIS_URL` when the replay store is Redis, memory otherwise). The retry carries `_kyaos_resume` and the DelegationCredential as `_kyaos_delegation`. In `DEMO_MODE` the bearers `demo-agent` and `demo-agent-2` are agents with a DID and `orders:read` only, and the retry's credential is checked structurally by `src/demo-authorizer.ts` (invoker, invocationTarget, allowedAction, validUntil, a `proof` present; no signature verification, which stories F-2 and L3-H bring); outside demo mode every retry is refused until a verifier is wired in. `AUDIT_LOG_FILE` appends every audit event as a JSON line, which is how the e2e suite sees the challenges without a HelixID stack.

## Discovery at `/.well-known/mcp` (story L1-D)

Whenever `SERVICE_DID` is a `did:web` or `did:key`, the server answers `GET /.well-known/mcp` with the KYA-OS discovery document: the DID, `endpoints.tools` at `KYAOS_PUBLIC_ORIGIN` (default: the origin of `MCP_RESOURCE`), `endpoints.handshake` while the KYA-OS layer runs with sessions, `clockSkewSeconds` (the handshake's), `capabilities` (`proofs` true with `SERVICE_SIGNING_KEY`; the rest false, nothing else is on in this sample) and, with `STATUS_LIST_CREDENTIAL`, that URL. The document is validated against the schema at startup; `WELL_KNOWN_MCP=0` turns the route off (404). Behind a proxy, forward `/.well-known/mcp` at the origin root to this process and set `KYAOS_PUBLIC_ORIGIN` (see `mcp-middleware/docs/well-known.md`).

```bash
curl -s localhost:3700/.well-known/mcp | jq .
```

A `SERVICE_DID` of another method (a `did:hedera` from a Helix stack, say) cannot be the document's `serverDid`, so the route stays off and the startup line says why.
