// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//    http://www.apache.org/licenses/LICENSE-2.0

// The starter in examples/connect-github, run as a user would run it: node on
// the built package, against a Helix stand-in, with a git that records what
// it was given.
import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { chmod, copyFile, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const PACKAGE = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
const STARTER = resolve(PACKAGE, '../examples/connect-github/index.mjs');
const AGENT = 'did:web:helix.test:agents:repo-helper';
const TOKEN = 'ghs_starter_token_value';

interface Reply {
  status: number;
  body: unknown;
}

let server: Server;
let base: string;
let work: string;
let answers: Record<string, Reply> = {};
const asked: string[] = [];

const read = async (request: IncomingMessage): Promise<string> => {
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString();
};

beforeAll(async () => {
  server = createServer(async (request, response) => {
    await read(request);
    const route = `${request.method} ${request.url?.split('?')[0]}`;
    asked.push(route);
    // The custodial signer: Helix signs for the agent (the stand-in checks nothing).
    const reply: Reply = route === `POST /v1/agents/${encodeURIComponent(AGENT)}/sign`
      ? { status: 200, body: { kid: `${AGENT}#key-1`, signature: Buffer.alloc(64, 1).toString('base64url') } }
      : (answers[route] ?? { status: 404, body: { error: { code: 'not_found', message: route } } });
    response.writeHead(reply.status, { 'content-type': 'application/json' });
    response.end(JSON.stringify(reply.body));
  });
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  // The starter with the built package as its @helixid/sdk-js, and a git that records its arguments and config.
  work = await mkdtemp(join(tmpdir(), 'connect-github-'));
  await copyFile(STARTER, join(work, 'index.mjs'));
  await mkdir(join(work, 'node_modules/@helixid'), { recursive: true });
  await symlink(PACKAGE, join(work, 'node_modules/@helixid/sdk-js'), 'dir');
  await mkdir(join(work, 'bin'));
  await writeFile(
    join(work, 'bin/git'),
    '#!/bin/sh\nprintf "%s\\n" "$*" "$GIT_CONFIG_COUNT" "$GIT_CONFIG_KEY_0" "$GIT_CONFIG_VALUE_0" "$GIT_TERMINAL_PROMPT" > "$GIT_RECORD"\n',
  );
  await chmod(join(work, 'bin/git'), 0o755);
});

afterAll(async () => {
  await new Promise<void>((done) => server.close(() => done()));
  await rm(work, { recursive: true, force: true });
});

const connection = { id: 'conn_1', connector: 'github-app', status: 'active', account: { id: '1', login: 'octocat' }, scopes: ['repo:read:acme/api'] };

function starter(): Promise<{ code: number; stdout: string; stderr: string; git: string | undefined }> {
  const record = join(work, `git-${asked.length}.txt`);
  return new Promise((done) => {
    execFile(
      process.execPath,
      ['index.mjs'],
      {
        cwd: work,
        env: { PATH: `${join(work, 'bin')}:${process.env['PATH'] ?? ''}`, HELIX_AGENT_DID: AGENT, HELIX_API_KEY: 'hx_test', HELIX_API_URL: base, REPO: 'acme/api', APP_USER_ID: 'u_42', GIT_RECORD: record },
      },
      (error, stdout, stderr) => {
        void (existsSync(record) ? readFile(record, 'utf8') : Promise.resolve(undefined)).then((git) =>
          done({ code: error ? ((error as { code?: number }).code ?? 1) : 0, stdout, stderr, git }),
        );
      },
    );
  });
}

describe('examples/connect-github', () => {
  it('is under 50 lines', async () => {
    expect((await readFile(STARTER, 'utf8')).trimEnd().split('\n').length).toBeLessThan(50);
  });

  it('prints the link, waits, and clones with the token in a per-command header, never printing it', async () => {
    answers = {
      'POST /v1/connections': { status: 201, body: { outcome: 'link_created', connection: { ...connection, status: 'pending' }, authorizationUrl: `${base}/consent?t=1`, expiresAt: '2026-12-14T10:10:00.000Z' } },
      'GET /v1/connections/conn_1': { status: 200, body: connection },
      'POST /v1/token': { status: 200, body: { access_token: TOKEN, token_type: 'Bearer', scope: 'repo:read:acme/api' } },
    };
    const run = await starter();
    expect(run.stderr).toBe('');
    expect(run.code).toBe(0);
    expect(run.stdout).toBe(`Open this link to connect GitHub (until 2026-12-14T10:10:00.000Z):\n  ${base}/consent?t=1\nCloned acme/api as octocat.\n`);
    expect(run.git!.split('\n').slice(0, 5)).toEqual([
      'clone --depth=1 https://github.com/acme/api.git',
      '1',
      'http.https://github.com/.extraheader',
      `AUTHORIZATION: basic ${Buffer.from(`x-access-token:${TOKEN}`).toString('base64')}`,
      '0',
    ]);
    expect(run.stdout).not.toContain(TOKEN);
  });

  it('says "Already connected." and clones without a link', async () => {
    answers['POST /v1/connections'] = { status: 200, body: { outcome: 'already_connected', connection } };
    const before = asked.length;
    const run = await starter();
    expect(run.stdout).toBe('Already connected.\nCloned acme/api as octocat.\n');
    expect(asked.slice(before).filter((route) => !route.endsWith('/sign'))).toEqual(['POST /v1/connections', 'POST /v1/token']);
  });

  it("prints a refusal with Helix's fix link, and exits 1", async () => {
    const fixUrl = 'https://app.helixid.dev/agents/x/connectors?connector=github-app';
    answers['POST /v1/connections'] = { status: 403, body: { error: { code: 'capability_missing', message: 'The agent needs github:repo:read', fixUrl } } };
    const run = await starter();
    expect(run.code).toBe(1);
    expect(run.stderr).toBe(`Helix refused: The agent needs github:repo:read (capability_missing)\nFix it here: ${fixUrl}\n`);
    expect(run.git).toBeUndefined();
  });
});
