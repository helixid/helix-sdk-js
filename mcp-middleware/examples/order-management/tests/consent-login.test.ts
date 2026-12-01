// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

// The sample's consent page: its own login, then Helix's page with the pass the service signed.
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { CONSENT_SESSION_COOKIE, createConsentLogin } from '../src/consent-login.js';

let server: Server | undefined;

afterEach(async () => {
  await new Promise<void>((resolve) => (server ? server.close(() => resolve()) : resolve()));
  server = undefined;
});

/** The login page on a real port; anything it does not answer is a 404 here. */
async function serve(start: (startId: string, username: string) => Promise<string | undefined>): Promise<string> {
  const login = createConsentLogin({ users: new Map([['ada', 'pw-a']]), start, serviceName: 'Orders <&>' });
  server = createServer((req, res) => {
    void login.handle(req, res).then((handled) => {
      if (!handled) res.writeHead(404).end();
    });
  });
  await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${(server!.address() as AddressInfo).port}`;
}

const post = (base: string, fields: Record<string, string>, cookie?: string): Promise<Response> =>
  fetch(`${base}/consent/login`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded', ...(cookie === undefined ? {} : { cookie }) },
    body: new URLSearchParams(fields).toString(),
  });

describe('createConsentLogin', () => {
  it('shows the login when signed out, then sends the logged-in user to Helix with their name', async () => {
    const started: Array<[string, string]> = [];
    const base = await serve(async (startId, username) => {
      started.push([startId, username]);
      return `https://helix.example/consent/r?pass=${startId}`;
    });

    const form = await fetch(`${base}/consent?start=s1`);
    expect(form.status).toBe(200);
    const html = await form.text();
    expect(html).toContain('data-testid="sp-login-form"');
    expect(html).toContain('name="start" value="s1"');
    expect(html).toContain('Orders &lt;&amp;&gt;');
    expect(started).toEqual([]);

    const wrong = await post(base, { start: 's1', username: 'ada', password: 'nope' });
    expect(wrong.status).toBe(401);
    expect(await wrong.text()).toContain('data-testid="sp-login-error"');
    expect((await post(base, { start: 's1', username: 'mallory', password: 'pw-a' })).status).toBe(401);

    const signedIn = await post(base, { start: 's1', username: 'ada', password: 'pw-a' });
    expect(signedIn.status).toBe(303);
    expect(signedIn.headers.get('location')).toBe('https://helix.example/consent/r?pass=s1');
    const cookie = signedIn.headers.get('set-cookie')!;
    expect(cookie).toMatch(new RegExp(`^${CONSENT_SESSION_COOKIE}=[A-Za-z0-9_-]+; Path=/; HttpOnly; SameSite=Lax$`));
    expect(started).toEqual([['s1', 'ada']]);

    // Signed in already: the next consent link goes straight to Helix.
    const again = await fetch(`${base}/consent?start=s2`, { redirect: 'manual', headers: { cookie: cookie.split(';')[0]! } });
    expect(again.status).toBe(303);
    expect(started.at(-1)).toEqual(['s2', 'ada']);
    // A cookie this page did not set is no session.
    expect((await fetch(`${base}/consent?start=s3`, { headers: { cookie: `${CONSENT_SESSION_COOKIE}=forged` } })).status).toBe(200);
  });

  it('says the link expired when the start is spent, and answers nothing else', async () => {
    const base = await serve(async (startId) => {
      if (startId === 'odd') throw 'not an Error';
      if (startId === 'reused') return undefined;
      throw new Error('This consent link is no longer valid: go back to the agent and try again');
    });
    const spent = await post(base, { start: 'used', username: 'ada', password: 'pw-a' });
    expect(spent.status).toBe(410);
    expect(await spent.text()).toContain('no longer valid');
    expect(await (await post(base, { start: 'odd', username: 'ada', password: 'pw-a' })).text()).toContain('not an Error');
    // The user's live grant already answered the request: no redirect, just "go back to the agent".
    const reused = await post(base, { start: 'reused', username: 'ada', password: 'pw-a' });
    expect(reused.status).toBe(200);
    expect(await reused.text()).toContain('data-testid="sp-consent-reused"');
    expect((await fetch(`${base}/other`)).status).toBe(404);
    expect((await fetch(`${base}/consent/login`)).status).toBe(404);
    expect((await post(base, {})).status).toBe(401);
  });
});
