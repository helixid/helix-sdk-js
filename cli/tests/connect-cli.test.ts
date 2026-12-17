// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//    http://www.apache.org/licenses/LICENSE-2.0

// How the command line reaches the connect commands.
import { beforeEach, describe, expect, it, vi } from 'vitest';

const commands = vi.hoisted(() => ({ runConnect: vi.fn(), runConnectionsList: vi.fn(), runConnectionsDisconnect: vi.fn() }));
vi.mock('../src/commands/connect.js', async (importOriginal) => ({ ...(await importOriginal<object>()), DEFAULT_CONNECT_API_URL: 'https://api.helixid.dev', ...commands }));

const { runCli } = await import('../src/cli.js');
const helix = (...args: string[]): Promise<void> => runCli(['node', 'helix', ...args]);

describe('helix connect / connections on the command line', () => {
  beforeEach(() => vi.clearAllMocks());

  it('helix connect github passes every option, with read, 600 seconds and the hosted API by default', async () => {
    await helix('connect', 'github', '--repo', 'acme/api', '--app-user-id', 'u_42');
    expect(commands.runConnect).toHaveBeenCalledWith({
      connector: 'github',
      repo: 'acme/api',
      access: 'read',
      with: undefined,
      appUserId: 'u_42',
      label: undefined,
      returnUrl: undefined,
      apiUrl: process.env.HELIX_API_URL ?? 'https://api.helixid.dev',
      timeout: 600,
    });
    await helix('connect', 'github', '--repo', 'acme/api', '--access', 'write', '--with', 'pulls,checks', '--app-user-id', 'u_42', '--label', 'work', '--return-url', 'https://app.example/back', '--api-url', 'https://helix.test', '--timeout', '30');
    expect(commands.runConnect).toHaveBeenLastCalledWith({
      connector: 'github',
      repo: 'acme/api',
      access: 'write',
      with: 'pulls,checks',
      appUserId: 'u_42',
      label: 'work',
      returnUrl: 'https://app.example/back',
      apiUrl: 'https://helix.test',
      timeout: 30,
    });
  });

  it('helix connect refuses a --timeout that is not a whole number of seconds, and runs nothing', async () => {
    const written: string[] = [];
    vi.spyOn(process.stderr, 'write').mockImplementation((chunk: string | Uint8Array) => (written.push(String(chunk)), true));
    const exit = vi.spyOn(process, 'exit').mockImplementation(((code?: number) => {
      throw new Error(`exit ${code}`);
    }) as never);
    try {
      for (const bad of ['abc', '0', '-5']) {
        await expect(helix('connect', 'github', '--repo', 'acme/api', '--app-user-id', 'u_42', '--timeout', bad)).rejects.toThrow('exit 1');
        expect(written.join('')).toContain(`--timeout is a whole number of seconds above 0, not "${bad}"`);
      }
      expect(commands.runConnect).not.toHaveBeenCalled();
    } finally {
      exit.mockRestore();
      vi.restoreAllMocks();
    }
  });

  it('helix connections list and disconnect', async () => {
    await helix('connections', 'list', '--app-user-id', 'u_42', '--connector', 'github', '--api-url', 'https://helix.test');
    expect(commands.runConnectionsList).toHaveBeenCalledWith({ appUserId: 'u_42', connector: 'github', apiUrl: 'https://helix.test' });
    await helix('connections', 'disconnect', '--app-user-id', 'u_42', '--connector', 'github', '--label', 'work');
    expect(commands.runConnectionsDisconnect).toHaveBeenCalledWith(expect.objectContaining({ appUserId: 'u_42', connector: 'github', label: 'work', connection: undefined }));
    await helix('connections', 'disconnect', '--connection', 'conn_1');
    expect(commands.runConnectionsDisconnect).toHaveBeenLastCalledWith(expect.objectContaining({ connection: 'conn_1', appUserId: undefined }));
  });
});
