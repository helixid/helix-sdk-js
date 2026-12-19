// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

/**
 * This service's consent page, where consent starts: the challenge's link
 * lands on `GET /consent?start=<id>`. Signed out, the user sees this service's
 * login (demo users from KYAOS_CONSENT_USERS); signed in, the service creates
 * the consent request at Helix for that user and redirects there with a pass
 * it signed. Helix runs no login of its own and opens its page only with that
 * pass. A real service uses its own sign-in here instead of the demo users.
 *
 * The same page serves HelixID OAuth sign-in (`/oauth/login?helix_authorization=<id>`):
 * there `start` signs the login assertion for the authorization and answers
 * Helix's URL to send the browser back to.
 */

import { randomBytes } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';

/** The service's own sign-in cookie: which of its users is logged in on this browser. */
export const CONSENT_SESSION_COOKIE = 'order_session';

export interface ConsentLoginOptions {
  /** Username → password: the demo users this service logs in. */
  users: ReadonlyMap<string, string>;
  /**
   * After the login: the Helix consent page URL (with the pass) for that user,
   * or undefined when the user's live grant already answered the request;
   * throws for a spent or unknown start.
   */
  start(startId: string, username: string): Promise<string | undefined>;
  /** The page's heading. */
  serviceName?: string | undefined;
  /** Where the page is (GET); default `/consent`. */
  path?: string | undefined;
  /** Where the form posts; default `<path>/login`. */
  postPath?: string | undefined;
  /** The query parameter carrying the id `start` gets; default `start`. */
  param?: string | undefined;
  /** The sign-in cookie; default {@link CONSENT_SESSION_COOKIE}. */
  cookie?: string | undefined;
  /** The line above the form. */
  intro?: string | undefined;
}

export interface ConsentLogin {
  /** The paths it answers. */
  readonly paths: readonly string[];
  /** Answers the page and its form; false for any other request. */
  handle(req: IncomingMessage, res: ServerResponse): Promise<boolean>;
}

const escapeHtml = (value: string): string =>
  value.replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]!);

function cookieOf(req: IncomingMessage, name: string): string | undefined {
  for (const part of (req.headers.cookie ?? '').split(';')) {
    const at = part.indexOf('=');
    if (at !== -1 && part.slice(0, at).trim() === name) return part.slice(at + 1).trim();
  }
  return undefined;
}

async function formOf(req: IncomingMessage): Promise<URLSearchParams> {
  let body = '';
  for await (const chunk of req) {
    body += String(chunk);
    if (body.length > 8192) break;
  }
  return new URLSearchParams(body);
}

export function createConsentLogin(options: ConsentLoginOptions): ConsentLogin {
  const sessions = new Map<string, string>();
  const name = options.serviceName ?? 'Order Management';
  const path = options.path ?? '/consent';
  const postPath = options.postPath ?? `${path}/login`;
  const param = options.param ?? 'start';
  const cookie = options.cookie ?? CONSENT_SESSION_COOKIE;
  const intro = options.intro ?? 'Sign in to review what the agent asks to do.';

  const page = (res: ServerResponse, status: number, title: string, body: string, headers: Record<string, string> = {}): void => {
    res
      .writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', ...headers })
      .end(
        `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${escapeHtml(title)}</title></head>` +
          `<body><h1>${escapeHtml(name)}</h1>${body}</body></html>`,
      );
  };
  const loginForm = (res: ServerResponse, startId: string, status = 200, error?: string): void =>
    page(
      res,
      status,
      `Sign in to ${name}`,
      `<p>${escapeHtml(intro)}</p>` +
        (error === undefined ? '' : `<p data-testid="sp-login-error">${escapeHtml(error)}</p>`) +
        `<form method="post" action="${escapeHtml(postPath)}" data-testid="sp-login-form"><input type="hidden" name="start" value="${escapeHtml(startId)}">` +
        `<label>Username <input name="username" autocomplete="username" required></label>` +
        `<label>Password <input name="password" type="password" autocomplete="current-password" required></label>` +
        `<button type="submit" data-testid="sp-login-submit">Sign in</button></form>`,
    );
  const toHelix = async (res: ServerResponse, startId: string, username: string, headers: Record<string, string> = {}): Promise<void> => {
    let url: string | undefined;
    try {
      url = await options.start(startId, username);
    } catch (error) {
      page(res, 410, 'Consent link expired', `<p data-testid="sp-consent-expired">${escapeHtml(error instanceof Error ? error.message : String(error))}</p>`, headers);
      return;
    }
    if (url === undefined) {
      // The user already allowed this agent: nothing to ask, the agent picks the grant up by itself.
      page(res, 200, 'Already allowed', '<p data-testid="sp-consent-reused">You already allowed this. You can go back to the agent.</p>', headers);
      return;
    }
    res.writeHead(303, { location: url, 'cache-control': 'no-store', 'referrer-policy': 'no-referrer', ...headers }).end();
  };

  return {
    paths: [...new Set([path, postPath])],
    async handle(req, res): Promise<boolean> {
      const url = new URL(req.url ?? '/', 'http://localhost');
      if (url.pathname === path && req.method === 'GET') {
        const startId = url.searchParams.get(param) ?? '';
        const token = cookieOf(req, cookie);
        const username = token === undefined ? undefined : sessions.get(token);
        if (username === undefined) loginForm(res, startId);
        else await toHelix(res, startId, username);
        return true;
      }
      if (url.pathname === postPath && req.method === 'POST') {
        const form = await formOf(req);
        const startId = form.get('start') ?? '';
        const username = form.get('username') ?? '';
        if (!options.users.has(username) || options.users.get(username) !== form.get('password')) {
          loginForm(res, startId, 401, 'Wrong username or password');
          return true;
        }
        const token = randomBytes(24).toString('base64url');
        sessions.set(token, username);
        await toHelix(res, startId, username, { 'set-cookie': `${cookie}=${token}; Path=/; HttpOnly; SameSite=Lax` });
        return true;
      }
      return false;
    },
  };
}
