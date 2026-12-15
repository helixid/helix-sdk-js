// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//    http://www.apache.org/licenses/LICENSE-2.0

/**
 * A size limit on documents that come from outside (Entity Cards,
 * credentials and delegation hops, status lists, JWTs and compact JWS,
 * audit events), checked before any of it is validated, so a huge document
 * is refused for its size alone and never reaches a schema validator.
 *
 * The default is generous: 1 MiB, where a hosted card is about 3 KB and a
 * status list about 1 KB. Change it for the whole process with
 * {@link setMaxDocumentBytes}; the status list reader and the JSON Schema
 * validator also take a per-call `maxDocumentBytes`.
 */

/** The default limit: 1 MiB. */
export const DEFAULT_MAX_DOCUMENT_BYTES = 1024 * 1024;

let maxBytes = DEFAULT_MAX_DOCUMENT_BYTES;

function checkLimit(bytes: number): number {
  if (!Number.isSafeInteger(bytes) || bytes < 1) throw new RangeError('The document size limit must be a positive whole number of bytes');
  return bytes;
}

/** Sets the process-wide limit, in bytes; `undefined` restores the default (1 MiB). */
export function setMaxDocumentBytes(bytes: number | undefined): void {
  maxBytes = bytes === undefined ? DEFAULT_MAX_DOCUMENT_BYTES : checkLimit(bytes);
}

/** The process-wide limit, in bytes. */
export function getMaxDocumentBytes(): number {
  return maxBytes;
}

/** The limit a call uses: its own, when it gives one, else the process-wide one. */
export function documentLimit(override?: number | undefined): number {
  return override === undefined ? maxBytes : checkLimit(override);
}

/**
 * The size of `value` as JSON text, in UTF-8 bytes, counted without
 * serializing it, and only up to just past `limit` (it stops there). A string
 * counts as its own bytes (a compact JWT is measured as the token itself).
 */
export function documentBytes(value: unknown, limit = Number.MAX_SAFE_INTEGER): number {
  if (typeof value === 'string') return Buffer.byteLength(value, 'utf8');
  let total = 0;
  const stack: unknown[] = [value];
  const seen = new Set<object>();
  while (stack.length > 0 && total <= limit) {
    const item = stack.pop();
    if (typeof item === 'string') {
      total += Buffer.byteLength(item, 'utf8') + 2;
    } else if (typeof item === 'number' || typeof item === 'boolean' || typeof item === 'bigint') {
      total += String(item).length;
    } else if (item === null || item === undefined) {
      total += 4;
    } else if (typeof item === 'object') {
      // A cycle cannot come from JSON; it is counted once and not walked again.
      if (seen.has(item)) continue;
      seen.add(item);
      if (Array.isArray(item)) {
        total += 2 + Math.max(0, item.length - 1);
        for (const entry of item) stack.push(entry);
      } else {
        const keys = Object.keys(item);
        total += 2 + Math.max(0, keys.length - 1);
        for (const key of keys) {
          total += Buffer.byteLength(key, 'utf8') + 3;
          stack.push((item as Record<string, unknown>)[key]);
        }
      }
    }
  }
  return total;
}

/** Whether `value` is over the limit (the call's own, else the process-wide one). */
export function isDocumentTooLarge(value: unknown, override?: number | undefined): boolean {
  const limit = documentLimit(override);
  return documentBytes(value, limit) > limit;
}

/** What a refusal for size says. */
export function documentTooLargeMessage(what: string, override?: number | undefined): string {
  return `${what} is larger than ${documentLimit(override)} bytes, the most read`;
}

/** Thrown by {@link readJsonDocument} for a body over the limit; each caller turns it into its own refusal. */
export class DocumentTooLargeError extends Error {
  constructor(message = 'the document is larger than the size limit') {
    super(message);
    this.name = 'DocumentTooLargeError';
  }
}

/** The parts of a fetch answer {@link readJsonDocument} reads: a `fetch` `Response` has them all; a test stand-in may have only `json()`. */
export interface JsonDocumentResponse {
  json(): Promise<unknown>;
  text?: (() => Promise<string>) | undefined;
  headers?: { get(name: string): string | null } | undefined;
  body?: unknown;
}

function isByteStream(value: unknown): value is ReadableStream<Uint8Array> {
  return typeof (value as { getReader?: unknown } | null | undefined)?.getReader === 'function';
}

/**
 * Reads a fetched JSON document, measuring its raw body against the limit
 * (the call's own, else the process-wide one) before it is parsed: a declared
 * `content-length` over the limit is refused before the body is read, a
 * streamed body is read only up to just past the limit, and a body read as
 * text is measured in UTF-8 bytes. Throws {@link DocumentTooLargeError} for a
 * body over the limit, and what `JSON.parse` throws for one that is not JSON.
 * An answer with only `json()` is measured once parsed.
 */
export async function readJsonDocument(response: JsonDocumentResponse, override?: number | undefined): Promise<unknown> {
  const limit = documentLimit(override);
  const declared = response.headers?.get('content-length');
  if (declared !== null && declared !== undefined && /^\d+$/.test(declared.trim()) && Number(declared) > limit) throw new DocumentTooLargeError();
  let text: string;
  if (isByteStream(response.body)) {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > limit) {
        // Stop the download; a stream that fails to cancel changes nothing here.
        await Promise.allSettled([reader.cancel()]);
        throw new DocumentTooLargeError();
      }
      chunks.push(value);
    }
    text = Buffer.concat(chunks).toString('utf8');
  } else if (typeof response.text === 'function') {
    text = await response.text();
    if (Buffer.byteLength(text, 'utf8') > limit) throw new DocumentTooLargeError();
  } else {
    const value = await response.json();
    if (isDocumentTooLarge(value, override)) throw new DocumentTooLargeError();
    return value;
  }
  return JSON.parse(text) as unknown;
}
