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
 * Producer delivery modes (story A-2 point 3; AUDITABILITY.md, Delivery
 * semantics), as the `AuditSink` behind an `AuditTrail`:
 *
 * | Mode          | Response boundary                         | Honest claim |
 * |---------------|-------------------------------------------|--------------|
 * | `best-effort` | an append attempted                       | AAP-1 only   |
 * | `required`    | the recorder's signed receipt obtained    | AAP-2        |
 * | `buffered`    | the durable outbox acknowledged the item  | AAP-2, pending until delivered |
 *
 * `best-effort` is the default (Harish, 2026-11-28): a write the recorder
 * did not accept is logged as a warning and the caller goes on. `required`
 * is the fail-closed mode: the record throws, so a tool call whose audit
 * could not be written does not run. `buffered` refuses an ephemeral outbox
 * at construction (startup). The producer never sets time, sequence, epoch
 * or signature: it submits the frozen event and checks that the receipt
 * binds it.
 */

import type { AuditOutboxItemKey, AuditOutboxProvider } from './outbox.js';
import { auditOutboxItemKey } from './outbox.js';
import { assertEntryBindsSubmission, type AuditRecorderClient, type AuditRecorderSubmission, type SignedAuditEntry } from './recorder-client.js';
import type { AuditSink } from './sink.js';
import type { AuditProducerEvent, AuditTrailEntry } from './types.js';

export const AUDIT_DELIVERY_MODES = ['required', 'buffered', 'best-effort'] as const;
export type AuditDeliveryMode = (typeof AUDIT_DELIVERY_MODES)[number];
/** The mode a sink runs in when none is named: warn and go on. */
export const DEFAULT_AUDIT_DELIVERY: AuditDeliveryMode = 'best-effort';

/** At most one warning per sink in this many milliseconds; the ones held back are counted in the next. */
export const AUDIT_WARNING_INTERVAL_MS = 30_000;

/** Why a delivery failed, in one line: the error's message and, when it has one, its cause's. */
export function auditFailureReason(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  const cause = error instanceof Error ? (error as { cause?: unknown }).cause : undefined;
  const detail = cause instanceof Error ? cause.message : typeof cause === 'string' ? cause : undefined;
  return detail !== undefined && detail !== '' && !message.includes(detail) ? `${message}: ${detail}` : message;
}

/**
 * The default `onDeliveryFailure`: `HelixID: audit write failed: <reason>` on
 * `warn`, at most once per `AUDIT_WARNING_INTERVAL_MS`.
 */
export function auditFailureWarner(options: { warn?: (line: string) => void; clock?: () => number; label?: string } = {}): (error: unknown) => void {
  const warn = options.warn ?? ((line: string): void => console.warn(line));
  const clock = options.clock ?? Date.now;
  let last: number | undefined;
  let held = 0;
  return (error: unknown): void => {
    const now = clock();
    if (last !== undefined && now - last < AUDIT_WARNING_INTERVAL_MS) {
      held += 1;
      return;
    }
    const more = held > 0 ? ` (${held} more since the last warning)` : '';
    last = now;
    held = 0;
    warn(`HelixID: audit write failed${options.label !== undefined ? ` (${options.label})` : ''}: ${auditFailureReason(error)}${more}`);
  };
}

/** Misconfigured delivery, refused at startup. */
export class AuditDeliveryConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AuditDeliveryConfigError';
  }
}

export interface AuditDeliveryOptions {
  recorder: AuditRecorderClient;
  /** Default `best-effort`: a failed write warns and the caller goes on. */
  delivery?: AuditDeliveryMode;
  /** Required for `buffered`, and must be durable. */
  outbox?: AuditOutboxProvider;
  /** The ledger the producer expects; the managed recorder routes by tenant when absent. */
  ledgerId?: string;
  /** Pins `required` / `best-effort` appends to one epoch; never applied to buffered items. */
  expectedLedgerEpochId?: string;
  clock?: () => number;
  /**
   * A delivery failed (every mode; in `required` the record also throws).
   * Default in `best-effort`: a warning on the console (`auditFailureWarner`).
   */
  onDeliveryFailure?: (error: unknown, event: AuditProducerEvent) => void;
  /** A committed outbox item could not be acknowledged; it stays pending and redelivers to the same receipt. */
  onAcknowledgementFailure?: (error: unknown, event: AuditProducerEvent) => void;
}

export interface AuditFlushResult {
  delivered: number;
  failed: number;
}

/**
 * The sink that delivers each recorded event to the authoritative recorder
 * under the configured mode. In `best-effort` mode (the default) `append`
 * resolves either way and a failure is a warning; in `required` mode it
 * resolves with the signed entry and rejects when it could not be obtained;
 * in `buffered` mode it resolves once the outbox holds the item (`flush()` /
 * `start()` deliver it).
 */
export class AuditDeliverySink implements AuditSink {
  readonly delivery: AuditDeliveryMode;
  /** The assurance this configuration can honestly claim. */
  readonly profile: 'AAP-1' | 'AAP-2';
  private timer: ReturnType<typeof setInterval> | undefined;
  private flushing: Promise<AuditFlushResult> | undefined;
  private readonly onDeliveryFailure: ((error: unknown, event: AuditProducerEvent) => void) | undefined;

  constructor(private readonly options: AuditDeliveryOptions) {
    this.delivery = options.delivery ?? DEFAULT_AUDIT_DELIVERY;
    if (!AUDIT_DELIVERY_MODES.includes(this.delivery)) {
      throw new AuditDeliveryConfigError(`Unknown audit delivery mode ${String(this.delivery)}; use required, buffered or best-effort`);
    }
    if (this.delivery === 'buffered' && options.outbox?.capabilities.durability !== 'durable') {
      throw new AuditDeliveryConfigError('Buffered audit delivery requires a durable outbox; an ephemeral outbox is refused');
    }
    this.profile = this.delivery === 'best-effort' ? 'AAP-1' : 'AAP-2';
    this.onDeliveryFailure = options.onDeliveryFailure ?? (this.delivery === 'best-effort' ? auditFailureWarner() : undefined);
  }

  async append(entry: AuditTrailEntry): Promise<SignedAuditEntry | void> {
    const { event } = entry;
    if (this.delivery === 'buffered') {
      // Never epoch-pinned: an item may be delivered after a rollover, where
      // logical-ledger idempotency carries the retry guarantee.
      await this.options.outbox!.enqueue({
        eventId: event.eventId,
        submission: { ...(this.options.ledgerId !== undefined ? { ledgerId: this.options.ledgerId } : {}), producerEvent: event, encryptedEvidence: [] },
        enqueuedAt: (this.options.clock ?? Date.now)(),
        attempts: 0,
      });
      return undefined;
    }
    const submission: AuditRecorderSubmission = {
      ...(this.options.ledgerId !== undefined ? { ledgerId: this.options.ledgerId } : {}),
      ...(this.options.expectedLedgerEpochId !== undefined ? { expectedLedgerEpochId: this.options.expectedLedgerEpochId } : {}),
      producerEvent: event,
      encryptedEvidence: [],
    };
    try {
      return await this.submit(submission);
    } catch (error) {
      this.onDeliveryFailure?.(error, event);
      if (this.delivery === 'required') throw error;
      return undefined;
    }
  }

  /**
   * Delivers pending outbox items in order. A failure is counted on the item
   * and blocks the rest of that source for this pass (order within a source
   * is kept); once the recorder committed an item, an acknowledgement failure
   * never turns it into a delivery failure.
   */
  async flush(limit?: number): Promise<AuditFlushResult> {
    if (this.delivery !== 'buffered') return { delivered: 0, failed: 0 };
    if (this.flushing !== undefined) return this.flushing;
    this.flushing = this.flushOnce(limit).finally(() => {
      this.flushing = undefined;
    });
    return this.flushing;
  }

  /** Flushes on an interval until `stop()`; the timer does not keep the process alive. */
  start(intervalMs = 1_000): void {
    if (this.delivery !== 'buffered' || this.timer !== undefined) return;
    this.timer = setInterval(() => void this.flush().catch(() => undefined), intervalMs);
    this.timer.unref?.();
  }

  stop(): void {
    if (this.timer !== undefined) clearInterval(this.timer);
    this.timer = undefined;
  }

  private async flushOnce(limit: number | undefined): Promise<AuditFlushResult> {
    const outbox = this.options.outbox!;
    let delivered = 0;
    let failed = 0;
    const blocked = new Set<string>();
    for await (const item of outbox.pending(limit)) {
      const sourceId = item.submission.producerEvent.source.sourceId;
      if (blocked.has(sourceId)) continue;
      const key: AuditOutboxItemKey | string = outbox.capabilities.keyedBySource === true ? auditOutboxItemKey(item) : item.eventId;
      try {
        await this.submit(item.submission);
      } catch (error) {
        await outbox.markFailed(key, error);
        this.onDeliveryFailure?.(error, item.submission.producerEvent);
        blocked.add(sourceId);
        failed += 1;
        continue;
      }
      delivered += 1;
      try {
        await outbox.markDelivered(key);
      } catch (error) {
        this.options.onAcknowledgementFailure?.(error, item.submission.producerEvent);
      }
    }
    return { delivered, failed };
  }

  private async submit(submission: AuditRecorderSubmission): Promise<SignedAuditEntry> {
    const entry = await this.options.recorder.submit(submission);
    assertEntryBindsSubmission(entry, submission);
    return entry;
  }
}

export function createAuditDelivery(options: AuditDeliveryOptions): AuditDeliverySink {
  return new AuditDeliverySink(options);
}
