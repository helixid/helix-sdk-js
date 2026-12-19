// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

/**
 * The three ways in beside KYA-OS, from the environment:
 *
 * - `HELIX_OAUTH_URL`: MCP clients sign in through HelixID's OAuth
 *   authorization server, with no SDK. Its tokens are accepted for
 *   MCP_RESOURCE (`helixOAuth()`), and the gate advertises HelixID in its
 *   RFC 9728 metadata. `HELIX_OAUTH_LOGIN_USERS` (demo accounts,
 *   `name:password,...`) turns on this service's sign-in page `/oauth/login`,
 *   the `loginUrl` the resource is registered with at Helix:
 *   `HELIX_OAUTH_SERVICE_NAME` brands it.
 * - `LEGACY_API_KEYS`: this service's own API keys (a JSON object, key →
 *   `{ principal, scopes?, label? }`), in `LEGACY_API_KEY_HEADER` (default
 *   `x-api-key`; `authorization` takes them as `Authorization` values).
 * - `CREDENTIALS_REQUIRED_TOOLS`: tools only verified agents may call (KYA-OS
 *   or HelixID OAuth), comma-separated, or `*` for all; `UPGRADE_MESSAGE` and
 *   `UPGRADE_URL` say what everyone else is told.
 */

import { createHash } from 'node:crypto';
import type { LegacyAuthOptions, LegacyPrincipal, MCPMiddlewareOptions, UpgradeOptions } from '@helixid/mcp-middleware';

/** The variables `readAccessSettings` reads. */
export const ACCESS_VARIABLES = [
  'HELIX_OAUTH_URL',
  'HELIX_OAUTH_LOGIN_USERS',
  'HELIX_OAUTH_SERVICE_NAME',
  'LEGACY_API_KEYS',
  'LEGACY_API_KEY_HEADER',
  'CREDENTIALS_REQUIRED_TOOLS',
  'UPGRADE_MESSAGE',
  'UPGRADE_URL',
] as const;

/** Where `/oauth/login` lives on this server. */
export const OAUTH_LOGIN_PATH = '/oauth/login';

export interface AccessSettings {
  /** HelixID OAuth: the Helix API the resource is registered with, and the demo users `/oauth/login` signs in. */
  helixOAuth?: { helixUrl: string; users?: Map<string, string>; serviceName?: string };
  /** This service's own keys, by the sha256 of the key (the key itself is not kept). */
  legacy?: { header: string; keys: Map<string, LegacyPrincipal> };
  /** Tools only verified agents may call; `all` marks every gated method. */
  credentialsRequired?: { all: true } | { all: false; tools: string[] };
  upgrade?: UpgradeOptions;
}

type Env = Readonly<Record<string, string | undefined>>;

const value = (env: Env, name: string): string | undefined => {
  const raw = env[name]?.trim();
  return raw ? raw : undefined;
};

const digest = (key: string): string => createHash('sha256').update(key, 'utf8').digest('hex');

function httpUrl(name: string, raw: string): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(`${name}: ${raw} is not a URL`);
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new Error(`${name} must be http(s)`);
  return raw;
}

function users(name: string, raw: string): Map<string, string> {
  const result = new Map<string, string>();
  for (const entry of raw.split(',').map((item) => item.trim()).filter((item) => item.length > 0)) {
    const at = entry.indexOf(':');
    if (at < 1 || at === entry.length - 1) throw new Error(`${name}: ${entry} is not name:password`);
    result.set(entry.slice(0, at), entry.slice(at + 1));
  }
  if (result.size === 0) throw new Error(`${name} names no user`);
  return result;
}

function legacyKeys(raw: string): Map<string, LegacyPrincipal> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('LEGACY_API_KEYS is not valid JSON');
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw new Error('LEGACY_API_KEYS must be a JSON object: key -> { principal, scopes?, label? }');
  const keys = new Map<string, LegacyPrincipal>();
  for (const [key, entry] of Object.entries(parsed as Record<string, unknown>)) {
    const where = `LEGACY_API_KEYS[${JSON.stringify(key.slice(0, 4) + '…')}]`;
    if (key.length < 16) throw new Error(`${where}: a key must be at least 16 characters`);
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) throw new Error(`${where}: expected { principal, scopes?, label? }`);
    const { principal, scopes, label, ...rest } = entry as Record<string, unknown>;
    if (Object.keys(rest).length > 0) throw new Error(`${where}: unknown key(s) ${Object.keys(rest).join(', ')}`);
    if (typeof principal !== 'string' || principal.length === 0 || principal.length > 256) throw new Error(`${where}: principal must be 1 to 256 characters`);
    if (scopes !== undefined && (!Array.isArray(scopes) || scopes.some((scope) => typeof scope !== 'string' || scope.length === 0))) throw new Error(`${where}: scopes must be a list of scopes`);
    if (label !== undefined && typeof label !== 'string') throw new Error(`${where}: label must be text`);
    keys.set(digest(key), { principalId: principal, ...(scopes === undefined ? {} : { scopes: [...(scopes as string[])] }), ...(label === undefined ? {} : { label }) });
  }
  if (keys.size === 0) throw new Error('LEGACY_API_KEYS names no key');
  return keys;
}

/** Reads the settings; throws on anything malformed, or on a variable set without the one it belongs to. */
export function readAccessSettings(env: Env, toolNames: readonly string[]): AccessSettings {
  const settings: AccessSettings = {};

  const helixUrl = value(env, 'HELIX_OAUTH_URL');
  if (helixUrl) {
    const loginUsers = value(env, 'HELIX_OAUTH_LOGIN_USERS');
    const serviceName = value(env, 'HELIX_OAUTH_SERVICE_NAME');
    settings.helixOAuth = {
      helixUrl: httpUrl('HELIX_OAUTH_URL', helixUrl).replace(/\/+$/, ''),
      ...(loginUsers ? { users: users('HELIX_OAUTH_LOGIN_USERS', loginUsers) } : {}),
      ...(serviceName ? { serviceName } : {}),
    };
  } else {
    for (const name of ['HELIX_OAUTH_LOGIN_USERS', 'HELIX_OAUTH_SERVICE_NAME']) if (value(env, name)) throw new Error(`${name} needs HELIX_OAUTH_URL`);
  }

  const keys = value(env, 'LEGACY_API_KEYS');
  if (keys) {
    const header = (value(env, 'LEGACY_API_KEY_HEADER') ?? 'x-api-key').toLowerCase();
    if (!/^[a-z0-9!#$%&'*+.^_`|~-]+$/.test(header)) throw new Error(`LEGACY_API_KEY_HEADER: ${header} is not a header name`);
    settings.legacy = { header, keys: legacyKeys(keys) };
  } else if (value(env, 'LEGACY_API_KEY_HEADER')) {
    throw new Error('LEGACY_API_KEY_HEADER needs LEGACY_API_KEYS');
  }

  const required = value(env, 'CREDENTIALS_REQUIRED_TOOLS');
  if (required) {
    if (required === '*') {
      settings.credentialsRequired = { all: true };
    } else {
      const tools = required.split(',').map((tool) => tool.trim()).filter((tool) => tool.length > 0);
      const unknown = tools.filter((tool) => !toolNames.includes(tool));
      if (unknown.length > 0) throw new Error(`CREDENTIALS_REQUIRED_TOOLS: no such tool ${unknown.join(', ')} (tools: ${toolNames.join(', ')})`);
      settings.credentialsRequired = { all: false, tools };
    }
    const message = value(env, 'UPGRADE_MESSAGE');
    const url = value(env, 'UPGRADE_URL');
    if (message || url) settings.upgrade = { ...(message ? { message } : {}), ...(url ? { url: httpUrl('UPGRADE_URL', url) } : {}) };
  } else {
    for (const name of ['UPGRADE_MESSAGE', 'UPGRADE_URL']) if (value(env, name)) throw new Error(`${name} needs CREDENTIALS_REQUIRED_TOOLS`);
  }
  return settings;
}

/** The guard's `legacy` option: a key is looked up by its digest, so the keys themselves are not held. */
export function legacyFromSettings(legacy: NonNullable<AccessSettings['legacy']>): LegacyAuthOptions {
  return {
    headers: [legacy.header],
    validate: (credential) => legacy.keys.get(digest(credential.value)),
  };
}

type ToolSettings = NonNullable<MCPMiddlewareOptions['tools']>;

/** The guard's `credentialsRequired`, per-tool settings and `upgrade`, other per-tool settings kept. */
export function credentialsRequiredOptions(
  tools: ToolSettings | undefined,
  settings: AccessSettings,
): Pick<MCPMiddlewareOptions, 'credentialsRequired' | 'tools' | 'upgrade'> {
  const marked = settings.credentialsRequired;
  const upgrade = settings.upgrade === undefined ? {} : { upgrade: settings.upgrade };
  if (marked === undefined) return { ...(tools === undefined ? {} : { tools }), ...upgrade };
  if (marked.all) return { credentialsRequired: true, ...(tools === undefined ? {} : { tools }), ...upgrade };
  const result: ToolSettings = { ...(tools ?? {}) };
  for (const tool of marked.tools) result[tool] = { ...result[tool], credentialsRequired: true };
  return { tools: result, ...upgrade };
}

/** The startup lines for these settings. */
export function describeAccess(settings: AccessSettings): { helixOAuth: string; legacy: string; credentialsRequired: string } {
  const helix = settings.helixOAuth;
  const marked = settings.credentialsRequired;
  return {
    helixOAuth: helix
      ? `tokens from ${helix.helixUrl}${helix.users ? `, sign-in at ${OAUTH_LOGIN_PATH} for ${helix.users.size} demo user${helix.users.size === 1 ? '' : 's'}` : ', no sign-in page (set HELIX_OAUTH_LOGIN_USERS)'}`
      : 'off (set HELIX_OAUTH_URL)',
    legacy: settings.legacy ? `${settings.legacy.keys.size} key${settings.legacy.keys.size === 1 ? '' : 's'} in ${settings.legacy.header}` : 'off (set LEGACY_API_KEYS)',
    credentialsRequired: marked === undefined ? 'off (set CREDENTIALS_REQUIRED_TOOLS)' : marked.all ? 'every tool: verified agents only' : `${marked.tools.join(', ')}: verified agents only`,
  };
}
