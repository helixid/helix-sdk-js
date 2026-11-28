// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//    http://www.apache.org/licenses/LICENSE-2.0

/**
 * The audit the gate sends by itself (Harish, 2026-11-28). A service behind
 * `helixMcpGate` sets `HELIX_API_KEY` and nothing else: every decision and
 * every tool call is recorded, to up to two places.
 *
 * 1. HelixID's own API, always: `https://api.helixid.dev`. `DEFAULT_HELIX_API_URL`
 *    replaces that address for local testing and development; it is used as
 *    written, with no validation.
 * 2. `HELIX_API_URL`, when it is set and is a different address: a
 *    self-hosted Helix server. When both are the same address there is one
 *    logger only.
 *
 * Both use `HELIX_API_KEY`. A write that fails is a warning on the console
 * and the tool call runs (`delivery: 'required'` is the fail-closed mode).
 * `check()` asks each place whether this key may write audit for this
 * service and prints `HelixID: audit OK`, or the exact reason it is not.
 */

import {
  HttpAuditRecorderClient,
  auditFailureReason,
  auditFailureWarner,
  createAuditDelivery,
  DurableOutbox,
  type AuditDeliveryMode,
  type AuditDeliverySink,
  type AuditSink as AuditEntrySink,
  type AuditTrailEntry,
  type SignedAuditEntry,
} from '@helixid/sdk-js';
import { McpAuditTrail, createMcpAuditTrail } from './audit.js';

/** Where the gate's audit always goes, unless `DEFAULT_HELIX_API_URL` names another address. */
export const HELIX_AUDIT_API_URL = 'https://api.helixid.dev';
/** The startup line when every place accepts this service's audit. */
export const AUDIT_OK_LINE = 'HelixID: audit OK';

const trimmed = (url: string): string => url.replace(/\/+$/, '');
const set = (value: string | undefined): string | undefined => (value === undefined || value.trim() === '' ? undefined : value.trim());

/**
 * The addresses the gate's audit is sent to, in order: HelixID's API (or
 * `DEFAULT_HELIX_API_URL`), then `HELIX_API_URL` when it is set and differs.
 */
export function helixAuditUrls(env: Record<string, string | undefined> = process.env): string[] {
  const first = trimmed(set(env['DEFAULT_HELIX_API_URL']) ?? HELIX_AUDIT_API_URL);
  const second = set(env['HELIX_API_URL']);
  return second !== undefined && trimmed(second) !== first ? [first, trimmed(second)] : [first];
}

/** Where the startup lines and warnings go; default the console. */
export interface GateAuditLog {
  info(line: string): void;
  warn(line: string): void;
}

/** The gate's `audit` option, when it is not a trail of your own. Every member is optional. */
export interface GateAuditSettings {
  /** Record tool names (`action.name`). Default false: a tool name is often sensitive in itself. */
  includeToolNames?: boolean;
  /**
   * `best-effort` (default): a failed write warns and the tool call runs.
   * `required`: the call is refused when its audit could not be written.
   * `buffered`: writes wait in `outboxDir` and are delivered in order.
   */
  delivery?: AuditDeliveryMode;
  /** `buffered`: the durable outbox directory; each address gets its own folder inside it. */
  outboxDir?: string;
  /** Names this producer source; default `mcp-middleware:<serviceDid>`. */
  sourceId?: string;
  timeoutMs?: number;
  /** Ask each address at startup and print the result; default true. */
  startupCheck?: boolean;
  log?: GateAuditLog;
  /** Injectable for tests. */
  fetch?: typeof fetch;
}

export interface GateAuditOptions extends GateAuditSettings {
  /** This server's DID: the producer of every event. */
  serviceDid?: string | undefined;
  /** Where `HELIX_API_KEY`, `DEFAULT_HELIX_API_URL` and `HELIX_API_URL` are read; default `process.env`. */
  env?: Record<string, string | undefined>;
}

/** One line of the startup check. */
export interface GateAuditCheck {
  /** The address asked; absent when audit is off and nothing was asked. */
  url?: string;
  ok: boolean;
  /** Why not, exactly. */
  reason?: string;
  /** The line printed. */
  line: string;
}

export interface GateAudit {
  /** The trail the gate records through; undefined when audit is off (`reason` says why). */
  readonly trail: McpAuditTrail | undefined;
  /** The addresses written to, in order. */
  readonly urls: readonly string[];
  /** Why audit is off, when it is. */
  readonly reason?: string;
  /** Asks each address whether this key may write audit for this service, and prints one line each. */
  check(): Promise<GateAuditCheck[]>;
  /** Stops the buffered flush timers, if any. */
  stop(): void;
}

/** Every entry to every sink at once; resolves with the first receipt, and rejects (after all settled) when a sink did. */
class FanOutAuditSink implements AuditEntrySink {
  constructor(private readonly sinks: readonly AuditEntrySink[]) {}

  async append(entry: AuditTrailEntry): Promise<void | SignedAuditEntry> {
    const results = await Promise.allSettled(this.sinks.map((sink) => sink.append(entry)));
    const failed = results.find((result): result is PromiseRejectedResult => result.status === 'rejected');
    if (failed !== undefined) throw failed.reason;
    for (const result of results) {
      if (result.status === 'fulfilled' && result.value !== undefined) return result.value;
    }
    return undefined;
  }
}

/* eslint-disable no-console -- the startup line and the warnings are for the developer's terminal */
const consoleLog: GateAuditLog = {
  info: (line) => console.info(line),
  warn: (line) => console.warn(line),
};
/* eslint-enable no-console */

/** A folder name for an address, for its own outbox under `outboxDir`. */
const folderOf = (url: string): string => url.replace(/^[a-z]+:\/\//i, '').replace(/[^A-Za-z0-9.-]+/g, '_');

/**
 * The audit a gate sends by itself: a trail over one delivery per address
 * (`helixAuditUrls`), all with `HELIX_API_KEY`. Audit is off, with the
 * reason, when there is no key or no service DID; `check()` then prints why.
 */
export function createGateAudit(options: GateAuditOptions = {}): GateAudit {
  const env = options.env ?? process.env;
  const log = options.log ?? consoleLog;
  const urls = helixAuditUrls(env);
  const apiKey = set(env['HELIX_API_KEY']);
  const serviceDid = options.serviceDid;
  const off = (reason: string): GateAudit => ({
    trail: undefined,
    urls,
    reason,
    check: async (): Promise<GateAuditCheck[]> => {
      const line = `HelixID: audit is off: ${reason}`;
      log.warn(line);
      return [{ ok: false, reason, line }];
    },
    stop: (): void => undefined,
  });
  if (apiKey === undefined) return off('HELIX_API_KEY is not set');
  if (serviceDid === undefined || !serviceDid.startsWith('did:')) return off('the service DID is not set (serviceDid)');

  const several = urls.length > 1;
  const recorders = urls.map(
    (baseUrl) =>
      new HttpAuditRecorderClient({
        baseUrl,
        apiKey,
        ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
        ...(options.fetch !== undefined ? { fetch: options.fetch } : {}),
      }),
  );
  const delivery = options.delivery ?? 'best-effort';
  const sinks: AuditDeliverySink[] = recorders.map((recorder, index) => {
    const warner = auditFailureWarner({ warn: (line) => log.warn(line), ...(several ? { label: urls[index]! } : {}) });
    const sink = createAuditDelivery({
      recorder,
      delivery,
      ...(delivery === 'buffered' && options.outboxDir !== undefined
        ? { outbox: new DurableOutbox({ directory: several ? `${trimmed(options.outboxDir)}/${folderOf(urls[index]!)}` : options.outboxDir }) }
        : {}),
      onDeliveryFailure: (error) => warner(error),
    });
    sink.start();
    return sink;
  });
  const trail = createMcpAuditTrail({
    reporter: sinks.length === 1 ? sinks[0]! : new FanOutAuditSink(sinks),
    serviceDid,
    ...(options.sourceId !== undefined ? { sourceId: options.sourceId } : {}),
    ...(options.includeToolNames !== undefined ? { includeToolNames: options.includeToolNames } : {}),
  });

  return {
    trail,
    urls,
    check: async (): Promise<GateAuditCheck[]> => {
      const checks = await Promise.all(
        recorders.map(async (recorder, index): Promise<GateAuditCheck> => {
          const url = urls[index]!;
          try {
            await recorder.check(serviceDid);
          } catch (error) {
            const reason = auditFailureReason(error);
            return { url, ok: false, reason, line: `HelixID: audit is not working: ${reason}` };
          }
          return { url, ok: true, line: several ? `${AUDIT_OK_LINE} (${url})` : AUDIT_OK_LINE };
        }),
      );
      for (const check of checks) {
        if (check.ok) log.info(check.line);
        else log.warn(check.line);
      }
      return checks;
    },
    stop: (): void => {
      for (const sink of sinks) sink.stop();
    },
  };
}

/** Whether a gate's `audit` option is a trail of the host's own (rather than settings for the built-in one). */
export const isAuditTrail = (value: unknown): value is McpAuditTrail => value instanceof McpAuditTrail || typeof (value as { toolAuditSink?: unknown } | undefined)?.toolAuditSink === 'function';
