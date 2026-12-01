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
//
// Duplicated verbatim from helix-core's status-list/schema.ts +
// status-list/index.ts (see the retire-core-package design). Fully
// self-contained (gzip + base64url + bit twiddling), so duplicating the
// whole thing rather than hand-extracting a types-only subset is simplest
// and lowest-risk -- golden vectors catch drift if the two copies diverge.

import { z } from 'zod';
import { gzipSync, gunzipSync } from 'node:zlib';
import { VC_CONTEXTS } from './schemas/vc.js';

export const StatusListCredentialSchema = z.object({
  '@context': z.array(z.string()).min(1),
  id: z.string(),
  type: z.array(z.string()),
  issuer: z.string(),
  validFrom: z.string(),
  credentialSubject: z.object({
    id: z.string(),
    type: z.literal('BitstringStatusList'),
    statusPurpose: z.literal('revocation'),
    encodedList: z.string(),
  }),
});

export interface StatusListCredential {
  '@context': string[];
  id: string;
  type: string[];
  issuer: string;
  validFrom: string;
  credentialSubject: {
    id: string;
    type: 'BitstringStatusList';
    statusPurpose: 'revocation';
    encodedList: string;
  };
}

function base64urlEncode(buffer: Buffer): string {
  return buffer.toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=/g, '');
}

function base64urlDecode(str: string): Buffer {
  const base64 = str.replace(/-/g, '+').replace(/_/g, '/');
  return Buffer.from(base64, 'base64');
}

/** The gzip header's OS byte (RFC 1952): 255, "unknown". */
const GZIP_OS_UNKNOWN = 0xff;

/**
 * gzip with the same bytes on every platform. zlib writes the OS it runs on
 * into the header (3 on Linux, 19 on macOS), so the same list would encode,
 * and be signed, differently by machine; the byte is set to "unknown".
 */
function gzipPortable(buffer: Buffer): Buffer {
  const compressed = gzipSync(buffer);
  compressed[9] = GZIP_OS_UNKNOWN;
  return compressed;
}

/**
 * Creates a new status list bitstring (W3C Bitstring Status List).
 * Default size: 131072 bits (16KB uncompressed).
 */
export function createStatusList(size: number = 131072): string {
  const buffer = Buffer.alloc(Math.ceil(size / 8), 0);
  const compressed = gzipPortable(buffer);
  return base64urlEncode(compressed);
}

/**
 * Flips a bit in the encoded status list.
 * 0 = valid, 1 = revoked.
 */
export function setBit(encodedList: string, index: number, value: 0 | 1): string {
  const compressed = base64urlDecode(encodedList);
  const buffer = gunzipSync(compressed);

  const byteIndex = Math.floor(index / 8);
  const bitIndex = index % 8;

  const byte = buffer[byteIndex];
  if (byte === undefined) throw new Error('Status list index out of bounds');

  if (value === 1) {
    buffer[byteIndex] = byte | (1 << (7 - bitIndex));
  } else {
    buffer[byteIndex] = byte & ~(1 << (7 - bitIndex));
  }

  const newCompressed = gzipPortable(buffer);
  return base64urlEncode(newCompressed);
}

/**
 * Reads a bit from the encoded status list.
 */
export function getBit(encodedList: string, index: number): 0 | 1 {
  const compressed = base64urlDecode(encodedList);
  const buffer = gunzipSync(compressed);

  const byteIndex = Math.floor(index / 8);
  const bitIndex = index % 8;

  const byte = buffer[byteIndex];
  if (byte === undefined) throw new Error('Status list index out of bounds');

  const bit = (byte >> (7 - bitIndex)) & 1;
  return bit === 1 ? 1 : 0;
}

/**
 * Returns the bit capacity of an encoded status list.
 */
export function getStatusListLength(encodedList: string): number {
  const compressed = base64urlDecode(encodedList);
  const buffer = gunzipSync(compressed);
  return buffer.length * 8;
}

/**
 * Builds the W3C Bitstring Status List credential JSON.
 */
export function buildStatusListCredential(
  listId: string, 
  encodedList: string, 
  issuerDid: string, 
  apiBaseUrl: string
): StatusListCredential {
  return {
    '@context': [...VC_CONTEXTS],
    id: `${apiBaseUrl}/v1/status-list/${listId}`,
    type: ['VerifiableCredential', 'BitstringStatusListCredential'],
    issuer: issuerDid,
    validFrom: new Date().toISOString(),
    credentialSubject: {
      id: `${apiBaseUrl}/v1/status-list/${listId}#list`,
      type: 'BitstringStatusList',
      statusPurpose: 'revocation',
      encodedList
    }
  };
}
