import { HelixClient } from '@helixid/sdk-js';
import { success } from '../lib/output.js';

export interface AgentOnboardOptions {
  token: string;
  apiUrl: string;
  /** Comma-separated list — matches the enrollment token's requestedDomains from `POST /v1/enrollment-tokens` / the console's Enroll page. */
  domains?: string;
}

/**
 * Completes onboarding (HelixClient.onboardAgent()) for an enrollment token
 * minted elsewhere — the console's Enroll page, or `POST /v1/enrollment-tokens`
 * directly. This does not mint its own token: the token is the operator's
 * proof that this agent is authorized to onboard with the scopes/domains it
 * was granted.
 *
 * This is the legacy enrolment route (`POST /v1/onboard`): the server
 * generates and holds the private key, so there is no local keypair, wallet
 * file or passphrase, and only `{ agentDid, vcId }` comes back. New agents
 * are created in the console (a Helix-held key by default) or, with a key of
 * your own, through `helix init`.
 */
export async function runAgentOnboard(options: AgentOnboardOptions): Promise<void> {
  const domains = options.domains
    ? options.domains.split(',').map((domain) => domain.trim()).filter(Boolean)
    : [];

  const client = new HelixClient(options.apiUrl);
  const result = await client.onboardAgent(options.token, domains);

  success(`Agent onboarded: ${result.agentDid}`);
  console.log('');
  console.log(`VC id: ${result.vcId}`);
}
