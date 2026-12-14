// Agent
export { AgentWallet, FileWalletStorage, PostgresWalletStorage } from './wallet/AgentWallet.js';
export type {
  PassphraseInput,
  WalletStorage,
  StoredWalletData,
  PgQueryable,
} from './wallet/AgentWallet.js';

// The Helix VP is gone (KYA-OS story C-C): no VPBuilder, signVP or verifyVP.
// An agent's call carries its request proof and delegation chain in
// params._meta (kyaos.withRequestProof); a service verifies it in-process
// (kyaos.verifier.verify, or @helixid/mcp-middleware).
export type { HeadersLike } from './http/headers.js';
// KYA-OS story F-1: the credential split. The store holds identity,
// capability attestations and delegation hops; presentChain() is what a
// request carries; signAttestations() is the owner's self-custody path.
export { CredentialStore, signAttestationDocument } from './core/credential-store.js';
export type {
  BitstringStatusEntry,
  CapabilityAttestation,
  CredentialSigner,
  CredentialStoreData,
  DataIntegrityProof,
  DelegationHop,
  PresentedChain,
  SignAttestationsOptions,
  StoredCredential,
} from './core/credential-store.js';

// Local Ed25519 linked-data proof create/verify -- signing stays client-side
// (see the SDK-API-only design); needed by issuers that aren't
// registered with helix-api (e.g. independent did:web Service Providers)
// to sign their own credentials directly.
export { createEd25519Proof, verifyEd25519Proof, type LinkedDataProof } from './core/proof.js';
export { SessionManager } from './session/index.js';

// Enrollment only / issuer API operations
export { HelixClient } from './client/HelixClient.js';
export type {
  CreateStatusListOptions,
  CreateServiceInput,
  AuditLogFilters,
  AuditLogEvent,
  AuditLogPage,
} from './client/HelixClient.js';

export * from './errors/index.js';
export * from './resolver/IDidResolver.js';
export * from './resolver/HelixDidResolver.js';
export * from './resolver/types.js';
export type {
  DIDDocument,
  ServiceEndpoint,
  VerificationMethod,
} from './core/did.js';
export { buildDIDDocument } from './core/did.js';
export type { DelegationLink } from './core/verification-types.js';
export type { SignedVC } from './core/schemas/vc.js';
// KYA-OS story L1-A: the agent's own Ed25519 key, generated client side; only
// its public half (JWK, did:key) ever leaves the process.
export {
  generateAgentKey,
  agentPublicKey,
  toPublicKeyJwk,
  toDidKey,
  publicKeyFromDidKey,
  publicKeyJwkBytes,
  assertNoPrivateMaterial,
  encodeBase58btc,
  decodeBase58btc,
  DEFAULT_AGENT_KEY_ID,
  type AgentKey,
  type AgentPublicKeyJwk,
} from './core/agent-key.js';
export {
  generateKeyPair,
  publicKeyToMultibase,
  multibaseToPublicKeyHex,
  signData,
  verifySignature,
  type KeyPair,
} from './core/keys.js';

// Canonical-hash computation is explicitly a client-side operation (see
// the SDK-API-only design § client-side ops) -- needed by verifiers
// that self-verify VPs/VCs without calling POST /v1/vp/verify.
export { hashCanonicalPayload, base58btcEncode, base58btcDecode, toCanonicalJson } from './core/vp-crypto.js';

// BitstringStatusList bit read is a pure local computation once the status
// list credential itself has been fetched -- also needed for self-verification.
export { getBit, buildStatusListCredential, createStatusList, type StatusListCredential } from './core/status-list-schema.js';
export { DEFAULT_MAX_DOCUMENT_BYTES, setMaxDocumentBytes, getMaxDocumentBytes, isDocumentTooLarge } from './core/document-limits.js';

// KYA-OS auditability (story A-1, AAP-1 Recorded): typed producer events,
// the trail that emits them, references, digests and the evidence vault. The
// legacy `AuditEvents` catalog is gone; producers record typed events through
// an `AuditTrail` whose sink delivers to the recorder (`createAuditDelivery`,
// `POST /v1/audit/submissions`).
export * from './audit/index.js';

// See the file comment in local-did-cache.ts -- an intentional no-op now
// that verification is always an API call, kept for test compatibility.
export { clearDIDCache } from './core/local-did-cache.js';
export type { SessionClaims, SessionIssueInput, SessionManagerOptions } from './session/index.js';

// Dev-only local session-bridge JWT verification (see the SDK-API-only design § client-side ops).
// issueJWT/decodeJWTUnsafe are intentionally not re-exported: issuance is server-side
// (session-bridge tokens come from POST /v1/vp/verify with session: true), so only
// verification -- given the API's published session public key -- belongs here.
export { verifyJWT } from './core/jwt.js';
// KYA-OS story C-A: Entity Card discovery (did.json → KyaOsEntityCard → card.json)
// through a SafeFetch, the strict card schema, and the server.json projection.
export {
  resolveEntityCard,
  resolveEntityCardFromServerMeta,
  fetchEntityCard,
  parseEntityCard,
  validateEntityCard,
  buildEntityCard,
  entityCardSummary,
  serverCardMeta,
  capabilityName,
  createSafeFetch,
  defaultOutboundFetch,
  fetchTransport,
  nodeTransport,
  isPublicUnicastAddress,
  parseDidWeb,
  didWebFor,
  isRawDidWebHost,
  ownDidWebProblem,
  didWebDocumentUrl,
  didWebCardUrl,
  isLoopbackHost,
  normalizeDid,
  sameDid,
  cardEndpointOf,
  kyaOsCardServiceEntry,
  EntityCardError,
  SafeFetchRefusedError,
  ENTITY_TYPES,
  KYA_OS_CARD_SERVICE_TYPE,
  KYA_OS_CARD_SERVICE_ID,
  KYA_OS_CARD_META_KEY,
  KYA_OS_CARD_REF_KEY,
  KYA_OS_CARD_WELL_KNOWN_PATH,
  PROOF_PROFILE_V1,
  SAFE_FETCH_MAX_BYTES,
  SAFE_FETCH_TIMEOUT_MS,
  SAFE_FETCH_MAX_REDIRECTS,
  type EntityCard,
  type EntityType,
  type Capability,
  type BitstringStatusListEntry,
  type BuildEntityCardInput,
  type EntityCardSummary,
  type ServerCardMeta,
  type ResolvedEntityCard,
  type ResolveEntityCardOptions,
  type SafeFetch,
  type SafeFetchOptions,
  type SafeFetchResponse,
  type SafeFetchTransport,
  type TransportRequest,
  type DnsLookup,
} from './core/entity-card.js';

// KYA-OS story F-3: custody preference. `helix init` (self-custody onboarding),
// HelixCustodialSigner (custodial agents sign through the API), the Signer the
// agent runtime takes (a request proof: kyaos.verifier.signRequestProof), and the custody API client;
// story C-E: rotateKey (a new self-custody key, only its public half registered).
export * as custody from './core/custody/index.js';
// The signing transport for the official MCP client: every tool call signed, consent handled inside.
export { helixTransport, HelixTransport } from './core/kyaos/transport.js';
export type { HelixTransportOptions } from './core/kyaos/transport.js';
export { EnvSigner, HelixCustodialSigner, HelixCustodyClient, helixInit, activateAgent, checkOwnHosting, changeToSelfCustody, rotateKey, reissueHop, rotationProof } from './core/custody/index.js';
export type { Signer, HelixInitOptions, HelixInitResult, HelixCustodialSignerOptions, KeyCustodyMode, DidHostingMode, CustodyLabel, RotateKeyOptions, HopReissueResult } from './core/custody/index.js';

// KYA-OS (stories rule 24): canonical JSON hashing, EdDSA JWS and the Signer,
// the session handshake and the client side of the detached response proof.
// `InvalidJWSError`, `ResponseProofError` and `NeedsAuthorizationError` come with the errors above.
export * as kyaos from './core/kyaos/index.js';
