export { helixidMCPMiddleware } from './middleware.js';
export { DEFAULT_OPEN_METHODS, RESOURCE_METHODS, PROMPT_METHODS } from './gate.js';
// The one-line HTTP gate: app.use(helixMcpGate({...})).
export { helixMcpGate } from './http-gate.js';
export type { HelixMcpGate, HelixMcpGateOptions, HelixMcpRequestState, GatedRequest, GateNext } from './http-gate.js';
export type { MCPMiddleware, AuthorizedCaller as MiddlewareCaller } from './middleware.js';
// One principal for every way in: KYA-OS, HelixID OAuth, third-party OAuth, the provider's own keys.
export { VERIFIED_AUTH_METHODS, principalOf } from './principal.js';
export type { HelixPrincipal, PrincipalAuthMethod, PrincipalSource } from './principal.js';
export { createJwtValidator, createIntrospectionValidator, createOAuthValidator, cnfJktOf } from './oauth.js';
export { createMcpAuditTrail, McpAuditTrail, ToolCallAudit, AUTH_VERIFICATION_PREFIX, authVerificationCode } from './audit.js';
// The audit the gate sends by itself: api.helixid.dev, and HELIX_API_URL when it differs.
export { AUDIT_OK_LINE, HELIX_AUDIT_API_URL, createGateAudit, helixAuditUrls } from './gate-audit.js';
export type { GateAudit, GateAuditCheck, GateAuditLog, GateAuditOptions, GateAuditSettings } from './gate-audit.js';
export { serveIdentity, resolveServerCard } from './identity.js';
export type { ServeIdentityOptions, ServedIdentity } from './identity.js';
export { DEFAULT_TRUSTED_ISSUERS } from './credentials.js';
export type { TrustedIssuers } from './credentials.js';
export { isTrustedIssuer, attestationTrust } from './trusted-issuers.js';
export { auth0, entra, helixOAuth, keycloak, okta } from './providers.js';
export type { ProviderIntrospection } from './providers.js';
export {
  buildProtectedResourceMetadata,
  protectedResourceMetadataUrl,
  toHttpErrorResponse,
} from './metadata.js';
export { MCPAuthError, ProofError, LevelError, ToolScopeError, AuthorizationServerUnavailableError, CredentialsRequiredError } from './errors.js';
// Per-tool "credentials required": a verified agent (KYA-OS or HelixID OAuth), not a provider key or third-party token.
export { CREDENTIALS_REQUIRED_REASON, DEFAULT_UPGRADE_MESSAGE, credentialsRequiredFor } from './credentials-required.js';
// KYA-OS signed needs_authorization and resume (story L3-E).
export * from './needs-authorization.js';
export * from './helix-consent.js';
export * from './service-login-consent.js';
// Sign-in for MCP clients using HelixID as their OAuth authorization server: the provider's login page.
export * from './helix-oauth-login.js';
export * from './resume-token-store.js';
export * from './resume-token-store-env.js';
export type { MCPMiddlewareOptions, MiddlewareVerifierOptions, MCPToolCall, LegacyAuthOptions, LegacyCredential, LegacyPrincipal, UpgradeOptions } from './types.js';
export type { AuthResult, OAuthAuthMethod, OAuthJwtOptions, OAuthIssuerOptions, OAuthIntrospectionOptions, OAuthOptions } from './oauth.js';
export type {
  AuditSink,
  ToolAuditEvent,
  McpAuditTrailOptions,
  McpAuditContext,
  ToolCallAuditOptions,
} from './audit.js';
export type {
  ProtectedResourceMetadata,
  ProtectedResourceMetadataInput,
  HttpErrorOptions,
  HttpErrorResponse,
} from './metadata.js';
export type { MCPAuthErrorCode, ProofErrorCode } from './errors.js';
// Story A-2: delivery to the HelixID recorder and audited tool handlers.
export {
  AUDIT_META_KEY,
  auditToolHandlers,
  auditUnavailableResponse,
  createHelixAuditDelivery,
  markAuditDegraded,
  runAuditedTool,
} from './audit-delivery.js';
export type { AuditedToolResult, HelixAuditDeliveryOptions, RunAuditedToolOptions, ToolRegistrar } from './audit-delivery.js';

// The local verifier the guard runs in-process on every tool call (story F-2).
export { createLocalVerifier, requestOf, unrecordedReporter, recordedByAuditTrail, cardEndpointOf, resolutionUrl, KYA_OS_CARD_SERVICE_TYPE } from './verify-locally.js';
export { createResolutionFetch, resolutionTarget, isPublicUnicastAddress, ResolutionRefusedError, RESOLUTION_MAX_BYTES, RESOLUTION_TIMEOUT_MS } from './resolution-fetch.js';
export type { ResolutionFetchOptions } from './resolution-fetch.js';
export { RevocationSignalClient, SseParser, createRevocationSignalClient } from './revocation-signals.js';
export type { RevocationSignalClientOptions, SignalReport, SignalOutcome } from './revocation-signals.js';
export type { LocalVerifier, LocalVerifierOptions, LocalVerifierCall, VerificationReport, ReportVerification, ResolverFetch } from './verify-locally.js';

// KYA-OS session, replay store and server response proof (story L2-A).
export * from './kyaos/index.js';

// The minimum Card level per tool (story C-C).
export { deriveConformanceLevel, derivedLevelOf, meetsMinimumLevel, minimumLevelFor, assertLevelPolicy, DEFAULT_MINIMUM_LEVEL, MINIMUM_LEVELS } from './level.js';
export type { MinimumLevel, DerivedLevel, LevelPolicy } from './level.js';
// The §11.2 request-proof check the guard runs through the local verifier (story C-C), for hosts that verify a proof alone.
export { verifyRequestProof } from './verify-request-proof.js';
// The /.well-known/mcp discovery document (story L1-D).
export {
  WELL_KNOWN_MCP_PATH,
  DEFAULT_WELL_KNOWN_VERSION,
  DEFAULT_SUPPORTED_DID_METHODS,
  DEFAULT_PROOF_ALGORITHMS,
  WellKnownMcpError,
  buildWellKnownMcp,
  createWellKnownMcp,
  validateWellKnownMcp,
  assertWellKnownMcp,
} from './well-known.js';
export type { WellKnownMcp, WellKnownMcpConfig, WellKnownMcpDocument, WellKnownMcpResponse, WellKnownMcpValidation, WellKnownCapabilities } from './well-known.js';

// KYA-OS story L3-D: forward delegation context on downstream calls.
export * from './delegation/index.js';
export type { InboundDelegationSettings } from './types.js';
