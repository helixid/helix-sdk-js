// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

/**
 * HelixCustodialSigner (KYA-OS story F-3 point 3): the Signer of a
 * custodial (`keyCustody: helix`) agent, service or owner. It holds no key:
 * `sign()` sends the bytes to the Helix API's signing endpoint, which signs
 * with the key Helix holds in its KeyStore and audits the signature. Because
 * it is a `Signer` like `EnvSigner`, application code is the same in both
 * custody modes; only the line that constructs the signer differs.
 *
 * Custodial agents are labelled `custody: helix` and are not part of any
 * KYA-OS conformance claim (SPEC §4.5). Verifiers still accept their proofs.
 */

import { HelixCustodyClient, type CustodySubjectKind, type FetchLike } from './client.js';
import { base64UrlDecode, base64UrlEncode } from './proof.js';
import { agentDidFromEnv, kidFragment, type Signer } from './signer.js';

/** HelixID's API: where a Helix-held key signs unless `apiUrl` or `HELIX_API_URL` says otherwise. */
export const HELIX_API_URL = 'https://api.helixid.dev';

export interface HelixCustodialSignerOptions {
  /** Default `HELIX_API_URL` from `env`, else HelixID's API. */
  apiUrl?: string | undefined;
  /** The agent's DID. Default `HELIX_AGENT_DID` from `env`. */
  did?: string | undefined;
  /** Fragment or full verification-method id of the Helix-held key. Default `key-1`. */
  kid?: string | undefined;
  /** What the DID is. Default `agent`. */
  subject?: CustodySubjectKind | undefined;
  adminApiKey?: string | undefined;
  /** The agent's API key. Default `HELIX_API_KEY` from `env` (unless `adminApiKey` or `client` is given). */
  apiKey?: string | undefined;
  /** Where `HELIX_AGENT_DID`, `HELIX_API_KEY` and `HELIX_API_URL` are read. Default `process.env`. */
  env?: Readonly<Record<string, string | undefined>> | undefined;
  fetch?: FetchLike | undefined;
  /** An existing custody client, instead of the connection options above. */
  client?: HelixCustodyClient | undefined;
}

export class HelixCustodialSigner implements Signer {
  readonly did: string;
  readonly kid: string;
  readonly #client: HelixCustodyClient;
  readonly #subject: CustodySubjectKind;

  constructor(options: HelixCustodialSignerOptions = {}) {
    const env = options.env ?? process.env;
    const set = (name: string): string | undefined => (env[name]?.trim() ? env[name]!.trim() : undefined);
    const did = options.did ?? agentDidFromEnv(env, 'HelixCustodialSigner');
    if (typeof did !== 'string' || !did.startsWith('did:')) throw new Error('HelixCustodialSigner: did must be a DID');
    this.did = did;
    this.kid = kidFragment(did, options.kid);
    this.#subject = options.subject ?? 'agent';
    const apiKey = options.apiKey ?? (options.adminApiKey === undefined ? set('HELIX_API_KEY') : undefined);
    if (options.client === undefined && apiKey === undefined && options.adminApiKey === undefined) {
      throw new Error('HelixCustodialSigner: pass apiKey, or set HELIX_API_KEY (the agent\'s API key)');
    }
    this.#client =
      options.client ??
      new HelixCustodyClient({ apiUrl: options.apiUrl ?? set('HELIX_API_URL') ?? HELIX_API_URL, adminApiKey: options.adminApiKey, apiKey, fetch: options.fetch });
  }

  async sign(data: Uint8Array): Promise<Uint8Array> {
    if (!(data instanceof Uint8Array)) throw new Error('HelixCustodialSigner: data to sign must be bytes');
    const response = await this.#client.sign(this.did, { payload: base64UrlEncode(data), kid: this.kid }, this.#subject);
    if (response.kid !== `${this.did}#${this.kid}`) {
      throw new Error(`HelixCustodialSigner: Helix signed with ${response.kid}, not ${this.did}#${this.kid}`);
    }
    const signature = typeof response.signature === 'string' ? base64UrlDecode(response.signature) : undefined;
    if (!signature || signature.length !== 64) throw new Error('HelixCustodialSigner: Helix did not return a 64-byte Ed25519 signature');
    return signature;
  }
}
