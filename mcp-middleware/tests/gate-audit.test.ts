// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

// The audit the gate sends by itself (Harish, 2026-11-28): where it goes, the startup line, and a
// failed write as a warning that never stops the tool call.
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, afterEach, describe, expect, it, vi } from 'vitest';
import { MemoryAuditSink, auditEventDigest, type AuditProducerEvent } from '@helixid/sdk-js';
import { makeAgent, proofMeta } from './proof-helpers.js';
import { AUDIT_OK_LINE, HELIX_AUDIT_API_URL, createGateAudit, createMcpAuditTrail, helixAuditUrls, helixMcpGate, helixidMCPMiddleware, type GatedRequest, type HelixMcpGate } from '../src/index.js';

const SERVICE = 'did:web:orders.helix.test';
const KEY = { HELIX_API_KEY: 'hak_service_key' };

/** A HelixID API stand-in: answers the check and receipts each submission; `down` and `status` make it fail. */
function fakeApi(options: { check?: number; submit?: number; down?: boolean } = {}) {
  const calls: Array<{ url: string; authorization: string | undefined; body: Record<string, unknown> }> = [];
  const state = { ...options };
  const doFetch: typeof fetch = async (input, init) => {
    const url = String(input);
    const body = JSON.parse(String(init!.body)) as Record<string, unknown>;
    calls.push({ url, authorization: (init!.headers as Record<string, string>)['authorization'], body });
    if (state.down) throw new TypeError('fetch failed', { cause: new Error('connect ECONNREFUSED 127.0.0.1:9') });
    if (url.endsWith('/v1/audit/check')) return new Response(JSON.stringify(state.check && state.check !== 200 ? { error: { code: 'REFUSED' } } : { ok: true }), { status: state.check ?? 200 });
    if (state.submit && state.submit !== 201) return new Response(JSON.stringify({ error: { code: 'AUDIT_JOURNAL_FAILURE' } }), { status: state.submit });
    const event = body['producerEvent'] as AuditProducerEvent;
    const eventDigest = auditEventDigest(event);
    return new Response(JSON.stringify({ entry: { core: { ledgerId: 'l', eventDigest, event }, eventDigest, entryDigest: eventDigest, recorderReceipt: { core: {}, jws: `receipt-${calls.length}` } } }), { status: 201 });
  };
  const submitted = (base: string): string[] => calls.filter((call) => call.url === `${base}/v1/audit/submissions`).map((call) => (call.body['producerEvent'] as AuditProducerEvent).eventType);
  return { calls, state, fetch: doFetch, submitted };
}

function recordingLog() {
  const lines: Array<[string, string]> = [];
  return { lines, log: { info: (line: string) => void lines.push(['info', line]), warn: (line: string) => void lines.push(['warn', line]) } };
}

const dirs: string[] = [];
afterAll(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

describe('helixAuditUrls', () => {
  it('always names HelixID\'s API first, and HELIX_API_URL second only when it is another address', () => {
    expect(HELIX_AUDIT_API_URL).toBe('https://api.helixid.dev');
    expect(helixAuditUrls({})).toEqual(['https://api.helixid.dev']);
    expect(helixAuditUrls({ HELIX_API_URL: 'https://helix.acme.example/' })).toEqual(['https://api.helixid.dev', 'https://helix.acme.example']);
    // The same address twice is one logger.
    expect(helixAuditUrls({ HELIX_API_URL: 'https://api.helixid.dev/' })).toEqual(['https://api.helixid.dev']);
    expect(helixAuditUrls({ HELIX_API_URL: '  ' })).toEqual(['https://api.helixid.dev']);
  });

  it('DEFAULT_HELIX_API_URL replaces the first address, as written', () => {
    expect(helixAuditUrls({ DEFAULT_HELIX_API_URL: 'http://localhost:3000' })).toEqual(['http://localhost:3000']);
    expect(helixAuditUrls({ DEFAULT_HELIX_API_URL: 'http://localhost:3000/', HELIX_API_URL: 'http://localhost:3000' })).toEqual(['http://localhost:3000']);
    expect(helixAuditUrls({ DEFAULT_HELIX_API_URL: 'not a url', HELIX_API_URL: 'http://localhost:3001' })).toEqual(['not a url', 'http://localhost:3001']);
    expect(helixAuditUrls({ DEFAULT_HELIX_API_URL: '' })).toEqual(['https://api.helixid.dev']);
  });

  it('reads process.env by default', () => {
    expect(helixAuditUrls()).toEqual(['https://api.helixid.dev']);
  });
});

describe('createGateAudit', () => {
  it('is off, with the reason, without a key or a service DID', async () => {
    const { lines, log } = recordingLog();
    const noKey = createGateAudit({ serviceDid: SERVICE, env: {}, log });
    expect([noKey.trail, noKey.reason, noKey.urls]).toEqual([undefined, 'HELIX_API_KEY is not set', ['https://api.helixid.dev']]);
    expect(await noKey.check()).toEqual([{ ok: false, reason: 'HELIX_API_KEY is not set', line: 'HelixID: audit is off: HELIX_API_KEY is not set' }]);
    noKey.stop();
    const noDid = createGateAudit({ env: KEY, log });
    expect(noDid.reason).toBe('the service DID is not set (serviceDid)');
    expect(createGateAudit({ serviceDid: 'orders', env: KEY, log }).trail).toBeUndefined();
    await noDid.check();
    expect(lines).toEqual([
      ['warn', 'HelixID: audit is off: HELIX_API_KEY is not set'],
      ['warn', 'HelixID: audit is off: the service DID is not set (serviceDid)'],
    ]);
  });

  it('prints "HelixID: audit OK" when the one address accepts this service\'s key, and records there', async () => {
    const api = fakeApi();
    const { lines, log } = recordingLog();
    const audit = createGateAudit({ serviceDid: SERVICE, env: KEY, fetch: api.fetch, log, includeToolNames: true, sourceId: 'orders-1', timeoutMs: 500 });
    expect(await audit.check()).toEqual([{ url: 'https://api.helixid.dev', ok: true, line: 'HelixID: audit OK' }]);
    expect(lines).toEqual([['info', AUDIT_OK_LINE]]);
    expect(api.calls[0]).toEqual({ url: 'https://api.helixid.dev/v1/audit/check', authorization: 'Bearer hak_service_key', body: { producer: SERVICE } });
    const recorded = await audit.trail!.tool('started', { toolName: 'lookup_order', outcome: 'unknown' });
    expect(recorded.receipt).toBeDefined();
    expect(recorded.event).toMatchObject({ action: { name: 'lookup_order' }, source: { sourceId: 'orders-1', producer: { did: SERVICE } } });
    expect(api.submitted('https://api.helixid.dev')).toEqual(['tool.call.started']);
    audit.stop();
  });

  it('writes to both addresses with the same key, and says which one is OK', async () => {
    const api = fakeApi();
    const { lines, log } = recordingLog();
    const audit = createGateAudit({ serviceDid: SERVICE, env: { ...KEY, DEFAULT_HELIX_API_URL: 'http://localhost:3000', HELIX_API_URL: 'http://localhost:4000/' }, fetch: api.fetch, log });
    expect(audit.urls).toEqual(['http://localhost:3000', 'http://localhost:4000']);
    await audit.check();
    expect(lines).toEqual([
      ['info', 'HelixID: audit OK (http://localhost:3000)'],
      ['info', 'HelixID: audit OK (http://localhost:4000)'],
    ]);
    await audit.trail!.session('established', { succeeded: true });
    expect(api.submitted('http://localhost:3000')).toEqual(['session.established']);
    expect(api.submitted('http://localhost:4000')).toEqual(['session.established']);
    expect(new Set(api.calls.map((call) => call.authorization))).toEqual(new Set(['Bearer hak_service_key']));
  });

  it('names the exact reason when an address is not working', async () => {
    const cases: Array<[Parameters<typeof fakeApi>[0], string]> = [
      [{ down: true }, 'HelixID: audit is not working: https://api.helixid.dev could not be reached: fetch failed'],
      [{ check: 401 }, 'HelixID: audit is not working: https://api.helixid.dev refused the API key (401)'],
      [{ check: 403 }, `HelixID: audit is not working: this API key cannot write audit for ${SERVICE} (403)`],
      [{ check: 404 }, 'HelixID: audit is not working: https://api.helixid.dev/v1/audit/check answered 404 REFUSED'],
    ];
    for (const [options, line] of cases) {
      const { lines, log } = recordingLog();
      const checks = await createGateAudit({ serviceDid: SERVICE, env: KEY, fetch: fakeApi(options).fetch, log }).check();
      expect(checks[0]).toMatchObject({ url: 'https://api.helixid.dev', ok: false, line });
      expect(lines).toEqual([['warn', line]]);
    }
  });

  it('a failed write is a warning naming the address, and the record goes on; the other address still gets it', async () => {
    const good = fakeApi();
    const bad = fakeApi({ submit: 503 });
    const { lines, log } = recordingLog();
    const route: typeof fetch = (input, init) => (String(input).startsWith('http://localhost:4000') ? bad.fetch(input, init) : good.fetch(input, init));
    const audit = createGateAudit({ serviceDid: SERVICE, env: { ...KEY, HELIX_API_URL: 'http://localhost:4000' }, fetch: route, log });
    const recorded = await audit.trail!.tool('started', { outcome: 'unknown' });
    expect(recorded.receipt).toBeDefined();
    expect(good.submitted('https://api.helixid.dev')).toEqual(['tool.call.started']);
    expect(lines).toEqual([['warn', 'HelixID: audit write failed (http://localhost:4000): The audit recorder refused the submission (503 AUDIT_JOURNAL_FAILURE)']]);
    // Both down: still no error, and no receipt.
    good.state.down = true;
    expect((await audit.trail!.tool('completed', { outcome: 'succeeded' })).receipt).toBeUndefined();
  });

  it('delivery "required" is the fail-closed option: the record fails when an address did not take it', async () => {
    const good = fakeApi();
    const bad = fakeApi({ submit: 503 });
    const { log } = recordingLog();
    const route: typeof fetch = (input, init) => (String(input).startsWith('http://localhost:4000') ? bad.fetch(input, init) : good.fetch(input, init));
    const audit = createGateAudit({ serviceDid: SERVICE, env: { ...KEY, HELIX_API_URL: 'http://localhost:4000' }, fetch: route, log, delivery: 'required' });
    await expect(audit.trail!.tool('started', { outcome: 'unknown' })).rejects.toThrow(/AUDIT_JOURNAL_FAILURE/);
    bad.state.submit = 201;
    expect((await audit.trail!.tool('started', { outcome: 'unknown' })).receipt).toBeDefined();
  });

  it('delivery "buffered" keeps one outbox per address under outboxDir', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'helix-gate-audit-'));
    dirs.push(directory);
    const api = fakeApi({ down: true });
    const { log } = recordingLog();
    const two = createGateAudit({ serviceDid: SERVICE, env: { ...KEY, HELIX_API_URL: 'http://localhost:4000' }, fetch: api.fetch, log, delivery: 'buffered', outboxDir: `${directory}/` });
    await two.trail!.tool('started', { outcome: 'unknown' });
    two.stop();
    expect(readdirSync(directory).sort()).toEqual(['api.helixid.dev', 'localhost_4000']);
    const single = mkdtempSync(join(tmpdir(), 'helix-gate-audit-'));
    dirs.push(single);
    const one = createGateAudit({ serviceDid: SERVICE, env: KEY, fetch: api.fetch, log, delivery: 'buffered', outboxDir: single });
    await one.trail!.tool('started', { outcome: 'unknown' });
    one.stop();
    expect(readdirSync(single)).toContain('pending');
    expect(() => createGateAudit({ serviceDid: SERVICE, env: KEY, log, delivery: 'buffered' })).toThrow(/durable outbox/);
  });

  it('logs to the console by default', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const info = vi.spyOn(console, 'info').mockImplementation(() => undefined);
    try {
      await createGateAudit({ serviceDid: SERVICE, env: {} }).check();
      await createGateAudit({ serviceDid: SERVICE, env: KEY, fetch: fakeApi().fetch }).check();
      expect(warn).toHaveBeenCalledWith('HelixID: audit is off: HELIX_API_KEY is not set');
      expect(info).toHaveBeenCalledWith('HelixID: audit OK');
    } finally {
      warn.mockRestore();
      info.mockRestore();
    }
  });
});

describe('helixMcpGate audit', () => {
  const servers: Server[] = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))));
  });

  async function serve(gate: HelixMcpGate) {
    const server = createServer((req: GatedRequest, res) => {
      gate(req, res, () => {
        const run = req.helixMcp!.wrapTool('lookup_order', async () => ({ content: [{ type: 'text', text: 'ok' }] }));
        void run().then((result) => res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ jsonrpc: '2.0', id: 1, result })));
      });
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    return (headers: Record<string, string> = { authorization: 'Bearer reader' }) =>
      fetch(`${base}/mcp`, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'lookup_order', arguments: {} } }) });
  }

  const base = {
    resource: 'http://127.0.0.1/mcp',
    validateOAuthToken: async (token: string) => {
      if (token === 'reader') return { sub: 'user-1', scopes: ['orders:read'] };
      throw new Error('unknown token');
    },
    toolScopes: { lookup_order: ['orders:read'] },
  };

  it('sends audit by itself with HELIX_API_KEY, checks it at startup, and records the whole call', async () => {
    const api = fakeApi();
    const { lines, log } = recordingLog();
    const gate = helixMcpGate({ ...base, serviceDid: SERVICE, env: KEY, audit: { fetch: api.fetch, log } });
    expect(await gate.auditReady).toEqual([{ url: 'https://api.helixid.dev', ok: true, line: 'HelixID: audit OK' }]);
    expect(lines).toEqual([['info', 'HelixID: audit OK']]);
    expect(gate.audit).toBeDefined();
    const call = await serve(gate);
    expect((await call()).status).toBe(200);
    expect(api.submitted('https://api.helixid.dev')).toEqual(['session.established', 'authorization.approved', 'tool.call.started', 'tool.call.completed']);
  });

  it('when every audit write fails the tool call still runs, with a warning', async () => {
    const api = fakeApi({ submit: 500 });
    const { lines, log } = recordingLog();
    const gate = helixMcpGate({ ...base, expectedTargetService: SERVICE, env: KEY, audit: { fetch: api.fetch, log, startupCheck: false } });
    expect(await gate.auditReady).toEqual([]);
    const response = await (await serve(gate))();
    expect(response.status).toBe(200);
    expect((await response.json()).result).toEqual({ content: [{ type: 'text', text: 'ok' }] });
    expect(lines).toEqual([['warn', 'HelixID: audit write failed: The audit recorder refused the submission (500 AUDIT_JOURNAL_FAILURE)']]);
  });

  it('takes the service DID from the verifier\'s settings too, and stays off (saying why) without a key', async () => {
    const { lines, log } = recordingLog();
    const withVerifier = helixMcpGate({ ...base, verifier: { serviceDid: SERVICE }, env: KEY, audit: { fetch: fakeApi().fetch, log } });
    expect((await withVerifier.auditReady)[0]).toMatchObject({ ok: true });
    const off = helixMcpGate({ ...base, serviceDid: SERVICE, env: {}, audit: { log } });
    expect(off.audit).toBeUndefined();
    expect(await off.auditReady).toEqual([{ ok: false, reason: 'HELIX_API_KEY is not set', line: 'HelixID: audit is off: HELIX_API_KEY is not set' }]);
    expect(lines.at(-1)).toEqual(['warn', 'HelixID: audit is off: HELIX_API_KEY is not set']);
    expect((await (await serve(off))()).status).toBe(200);
  });

  it('reads process.env when no env is given', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      const gate = helixMcpGate({ ...base, serviceDid: SERVICE });
      expect((await gate.auditReady)[0]).toMatchObject({ ok: false, reason: 'HELIX_API_KEY is not set' });
    } finally {
      warn.mockRestore();
    }
  });

  it('audit: false sends none and prints nothing; a trail of your own is used as it is, unchecked', async () => {
    const { lines } = recordingLog();
    const none = helixMcpGate({ ...base, serviceDid: SERVICE, env: KEY, audit: false });
    expect([none.audit, await none.auditReady]).toEqual([undefined, []]);
    const sink = new MemoryAuditSink();
    const trail = createMcpAuditTrail({ reporter: sink, serviceDid: SERVICE });
    const own = helixMcpGate({ ...base, serviceDid: SERVICE, env: KEY, audit: trail });
    expect(own.audit).toBe(trail);
    expect(await own.auditReady).toEqual([]);
    await (await serve(own))();
    expect(sink.eventTypes).toEqual(['session.established', 'authorization.approved', 'tool.call.started', 'tool.call.completed']);
    expect(lines).toEqual([]);
  });
});

describe('the verifier\'s report hook in the gate', () => {
  const agent = makeAgent();
  const service = 'did:web:orders.helix.test';
  /** One verified call through the gate's guard, with the verifier built from settings that set no report hook. */
  async function verifyOnce(env: Record<string, string>, audit?: false) {
    const said: string[] = [];
    const gate = helixMcpGate({
      resource: 'http://127.0.0.1/mcp',
      serviceDid: service,
      env,
      requiredScopes: [],
      minimumLevel: 'L1',
      verifier: { resolveDid: async () => agent.document as never, log: (line: string) => void said.push(line) },
      ...(audit === false ? { audit } : { audit: { fetch: fakeApi().fetch, log: { info: () => undefined, warn: () => undefined } } }),
    });
    await gate.auditReady;
    const call = { name: 'lookup_order', input: {} };
    await gate.guard.authorize({ ...call, _meta: await proofMeta(agent.signer, service, call, undefined, { now: Date.now() }) });
    return said;
  }

  it('says nothing when audit is on: the trail records each verification in the call\'s decision event', async () => {
    expect(await verifyOnce(KEY)).toEqual([]);
  });

  it('says once, and why, when audit is off', async () => {
    expect(await verifyOnce({})).toEqual(['[kya-os] local verifications are unrecorded: audit is off: HELIX_API_KEY is not set']);
    expect(await verifyOnce(KEY, false)).toEqual(['[kya-os] local verifications are unrecorded: audit: false']);
  });
});

describe('the guard\'s auditSink', () => {
  it('a sink that throws is a console warning by default, and the call is allowed', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      const guard = helixidMCPMiddleware({
        validateOAuthToken: async () => ({ sub: 'u', scopes: [] }),
        auditSink: async () => {
          throw new Error('recorder is down');
        },
      });
      const call = { name: 't', headers: { authorization: 'Bearer x' } };
      await expect(guard(call)).resolves.toBe(call);
      expect(warn.mock.calls.map((entry) => entry[0])).toEqual(['HelixID: audit write failed: recorder is down']);
    } finally {
      warn.mockRestore();
    }
  });
});
