// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//    http://www.apache.org/licenses/LICENSE-2.0

/**
 * `helix connect` and `helix connections list|disconnect`: a no-code check of
 * a connection, as the agent (`HELIX_AGENT_DID` with `HELIX_API_KEY`, or with
 * `HELIX_SIGNING_KEY` for an agent that holds its own key). The token is
 * used once and never printed.
 */

import { EnvSigner, HelixCustodialSigner, kyaos, type Signer } from '@helixid/sdk-js';
import chalk from 'chalk';

type ConnectionsClient = kyaos.connections.ConnectionsClient;
type Connection = kyaos.connections.Connection;

/** Helix's hosted API, used when neither `--api-url` nor `HELIX_API_URL` says otherwise. */
export const DEFAULT_CONNECT_API_URL = 'https://api.helixid.dev';

/** The names the CLI takes for a connector, and the connector they mean. GitHub is Helix's GitHub App. */
const CONNECTORS: Readonly<Record<string, string>> = { github: 'github-app', 'github-app': 'github-app' };
const DISPLAY_NAMES: Readonly<Record<string, string>> = { 'github-app': 'GitHub' };

export const connectorId = (name: string): string => CONNECTORS[name.trim().toLowerCase()] ?? name.trim();
export const connectorName = (id: string): string => DISPLAY_NAMES[id] ?? id;

export type Env = Readonly<Record<string, string | undefined>>;

// eslint-disable-next-line no-console -- the command prints its result
const printLine = (line: string): void => console.log(line);

export type GitHubFetch = (url: string, init: { headers: Record<string, string> }) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

/** What the commands run on; tests replace any of it. */
export interface ConnectDeps {
  env?: Env;
  /** The agent's Signer; default from the environment. */
  signer?: Signer;
  /** How Helix is called (default the global fetch). */
  fetch?: kyaos.connections.ConnectionsFetch;
  /** How GitHub is called (default the global fetch). */
  githubFetch?: GitHubFetch;
  sleep?: (ms: number) => Promise<void>;
  log?: (line: string) => void;
}

/** The agent's Signer from the environment: its own key when `HELIX_SIGNING_KEY` is set, else Helix holds it (`HELIX_API_KEY`). */
export async function signerFromEnv(env: Env): Promise<Signer> {
  if (!env['HELIX_AGENT_DID']?.trim()) throw new Error('Set HELIX_AGENT_DID to the agent\'s DID (from the console)');
  if (env['HELIX_SIGNING_KEY']?.trim()) return EnvSigner.fromEnv({ env });
  if (!env['HELIX_API_KEY']?.trim()) throw new Error('Set HELIX_API_KEY to the agent\'s API key (from the console), or HELIX_SIGNING_KEY when the agent holds its own key');
  return new HelixCustodialSigner({ env });
}

async function clientFor(apiUrl: string | undefined, deps: ConnectDeps): Promise<ConnectionsClient> {
  const env = deps.env ?? process.env;
  return kyaos.connections.createConnectionsClient({
    helixUrl: apiUrl ?? env['HELIX_API_URL'] ?? DEFAULT_CONNECT_API_URL,
    signer: deps.signer ?? (await signerFromEnv(env)),
    ...(deps.fetch === undefined ? {} : { fetch: deps.fetch }),
    ...(deps.sleep === undefined ? {} : { sleep: deps.sleep }),
  });
}

/** `--timeout`: a whole number of seconds above 0; anything else (`abc`, `-5`, `1.5`) is refused. */
export function parseTimeoutSeconds(value: string): number {
  const seconds = /^\s*\d+\s*$/.test(value) ? Number(value) : Number.NaN;
  if (!Number.isSafeInteger(seconds) || seconds < 1) throw new Error(`--timeout is a whole number of seconds above 0, not "${value}"`);
  return seconds;
}

/** A refusal as the user reads it: Helix's message and code, and the console page that fixes it. */
export function describeRefusal(error: unknown): string {
  if (error instanceof kyaos.connections.ConnectionFlowError) {
    // The signer failed on this machine: Helix was never asked, so it refused nothing.
    if (error.reason === kyaos.connections.ConnectionReasons.SIGNING_FAILED) return error.message;
    const lines = [`Helix refused: ${error.message} (${error.helixCode ?? error.reason})`];
    if (error.fixUrl) lines.push(`Fix it here: ${error.fixUrl}`);
    return lines.join('\n');
  }
  return error instanceof Error ? error.message : String(error);
}

/** Runs `step`; a Helix refusal becomes an Error whose message is {@link describeRefusal}'s. */
async function refusing<T>(step: () => Promise<T>): Promise<T> {
  try {
    return await step();
  } catch (error) {
    if (error instanceof kyaos.connections.ConnectionFlowError) throw new Error(describeRefusal(error), { cause: error });
    throw error;
  }
}

/** What `--with` takes, the scope kind and level each asks for, and how the CLI says it. `issues` is issues write. */
const WITH_EXTRAS: Readonly<Record<string, readonly [kyaos.connections.GitHubScopeKind, kyaos.connections.GitHubScopeLevel, string]>> = {
  pulls: ['pulls', 'write', 'open pull requests'],
  issues: ['issues', 'write', 'work on issues'],
  'issues:read': ['issues', 'read', 'read issues'],
  checks: ['checks', 'read', 'see CI results'],
  workflows: ['workflows', 'write', 'change workflow files'],
};

export interface WithExtra {
  kind: kyaos.connections.GitHubScopeKind;
  level: kyaos.connections.GitHubScopeLevel;
  /** How the CLI says it: "open pull requests". */
  words: string;
}

/**
 * `--with pulls,checks`: the extras, case-insensitive, each once in the
 * order given. Refused before anything is sent: a name it does not take,
 * `issues` with `issues:read`, and `workflows` without `--access write`.
 */
export function parseWith(value: string | undefined, access: 'read' | 'write'): WithExtra[] {
  if (value === undefined) return [];
  const names = value
    .split(',')
    .map((name) => name.trim().toLowerCase())
    .filter(Boolean);
  const unknown = names.find((name) => !Object.prototype.hasOwnProperty.call(WITH_EXTRAS, name));
  if (names.length === 0 || unknown !== undefined) throw new Error(`--with takes ${Object.keys(WITH_EXTRAS).join(', ')} (comma-separated), not "${unknown ?? value}"`);
  if (names.includes('issues') && names.includes('issues:read')) throw new Error('--with takes issues (read and write) or issues:read, not both');
  if (names.includes('workflows') && access !== 'write') throw new Error('--with workflows needs --access write: workflow files are pushed as code');
  return [...new Set(names)].map((name) => {
    const [kind, level, words] = WITH_EXTRAS[name]!;
    return { kind, level, words };
  });
}

export interface ConnectOptions {
  /** `github` (Helix's GitHub App). */
  connector: string;
  /** `owner/repo`. */
  repo: string;
  access?: string;
  /**
   * `--with`: more permissions in the repository, comma-separated: `pulls`,
   * `issues` (read and write), `issues:read`, `checks`, `workflows` (needs
   * `access` write).
   */
  with?: string;
  appUserId: string;
  label?: string;
  returnUrl?: string;
  apiUrl?: string;
  /** How long to wait for the user, in seconds; default 600. */
  timeout?: number;
}

export interface ConnectRun {
  outcome: kyaos.connections.ConnectOutcome;
  connection: Connection;
  /** What GitHub answered the one harmless call with. */
  github: { status: number; repository: string };
}

/**
 * `helix connect github --repo acme/api --access read --app-user-id u_42`
 * (plus `--with pulls,checks` for more than the code): asks Helix for the
 * connection, prints the consent link (or "already
 * connected"), waits for the user, gets a read-only token (also for
 * `--access write`) and makes one GitHub call with it (the repository's
 * metadata). Prints success, or the
 * exact refusal with its fix link. Never prints the token.
 */
export async function runConnect(options: ConnectOptions, deps: ConnectDeps = {}): Promise<ConnectRun> {
  const log = deps.log ?? printLine;
  const connector = connectorId(options.connector);
  if (connector !== 'github-app') throw new Error(`helix connect checks GitHub only: use "helix connect github", not "${options.connector}"`);
  const access = options.access ?? 'read';
  if (access !== 'read' && access !== 'write') throw new Error(`--access is read or write, not "${access}"`);
  const extras = parseWith(options.with, access);
  const scope = kyaos.connections.repoScope(access, options.repo);
  const extraScopes = extras.map((extra) => kyaos.connections.githubScope(extra.kind, extra.level, options.repo));
  // The check is one GET: a read-only token is enough, whatever access the connection has.
  const readScope = kyaos.connections.repoScope('read', options.repo);
  const timeout = options.timeout ?? 600;
  if (!Number.isSafeInteger(timeout) || timeout < 1) throw new Error(`--timeout is a whole number of seconds above 0, not "${String(timeout)}"`);
  const what = `${access === 'write' ? `read and write ${options.repo}` : `read ${options.repo}`}${extras.length === 0 ? '' : ` and ${extras.map((extra) => extra.words).join(', ')} there`}`;
  const client = await clientFor(options.apiUrl, deps);

  const started = await refusing(() =>
    client.connect({
      connector,
      scopes: [scope, ...extraScopes],
      appUserId: options.appUserId,
      ...(options.label === undefined ? {} : { label: options.label }),
      ...(options.returnUrl === undefined ? {} : { returnUrl: options.returnUrl }),
    }),
  );
  if (started.outcome === 'already_connected') {
    log(`Already connected: ${options.appUserId} already lets this agent ${what}. No link needed.`);
  } else {
    if (started.replaces !== undefined) {
      log(`Your current connection does not cover: ${kyaos.connections.scopesInWords(started.missingScopes ?? [])}; approve the new link (it replaces the old connection)`);
    }
    log(`${started.outcome === 'link_reused' ? 'The link from before is still waiting' : 'Ask the user to open this link'} to let this agent ${what} (it expires at ${started.expiresAt}):`);
    log(`  ${started.authorizationUrl}`);
    log('Waiting for the user to approve on Helix and sign in at GitHub...');
  }
  const connection = await refusing(() => client.waitUntilActive(started, { timeoutMs: timeout * 1000 }));
  const account = connection.account?.login ?? connection.account?.id ?? 'the GitHub account';
  if (started.outcome !== 'already_connected') log(`Connected: ${account}.`);

  // One read-only token for one GET, never printed or kept.
  const { accessToken } = await refusing(() => client.getToken({ connection: connection.id }, { scope: [readScope] }));
  const githubFetch: GitHubFetch = deps.githubFetch ?? ((url, init): ReturnType<GitHubFetch> => globalThis.fetch(url, init));
  const url = `https://api.github.com/repos/${options.repo}`;
  const answer = await githubFetch(url, {
    headers: { authorization: `Bearer ${accessToken}`, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28', 'user-agent': 'helix-cli' },
  });
  if (!answer.ok) {
    const body = (await answer.json().catch(() => undefined)) as { message?: unknown } | undefined;
    throw new Error(`GitHub refused the token for ${options.repo}: HTTP ${answer.status}${typeof body?.message === 'string' ? ` ${body.message}` : ''}`);
  }
  const repository = (await answer.json().catch(() => undefined)) as { full_name?: unknown } | undefined;
  const name = typeof repository?.full_name === 'string' ? repository.full_name : options.repo;
  log(chalk.green(`✓ The connection works: GitHub answered for ${name} with a read-only token Helix minted for ${account} (${readScope}).`));
  return { outcome: started.outcome, connection, github: { status: answer.status, repository: name } };
}

export interface ListConnectionsOptions {
  appUserId: string;
  connector?: string;
  apiUrl?: string;
}

/** `helix connections list --app-user-id u_42`: the user's connections held by this agent, one per line. */
export async function runConnectionsList(options: ListConnectionsOptions, deps: ConnectDeps = {}): Promise<Connection[]> {
  const log = deps.log ?? printLine;
  const client = await clientFor(options.apiUrl, deps);
  const connections = await refusing(() => client.list(options.appUserId, options.connector === undefined ? {} : { connector: connectorId(options.connector) }));
  if (connections.length === 0) {
    log(`No connections for ${options.appUserId}.`);
    return connections;
  }
  for (const connection of connections) {
    const account = connection.account?.login ?? connection.account?.id ?? '(not signed in yet)';
    log(`${connection.id}  ${connectorName(connection.connector)}  ${connection.label}  ${account}  ${connection.status}  ${connection.scopes.join(' ')}`);
  }
  return connections;
}

export interface DisconnectOptions {
  appUserId?: string;
  connector?: string;
  label?: string;
  /** One connection by id, in place of connector + user. */
  connection?: string;
  apiUrl?: string;
}

/**
 * `helix connections disconnect --app-user-id u_42 --connector github` (or
 * `--connection <id>`): Helix revokes the grants and the upstream tokens.
 */
export async function runConnectionsDisconnect(options: DisconnectOptions, deps: ConnectDeps = {}): Promise<kyaos.connections.RevokeResult> {
  const log = deps.log ?? printLine;
  let target: kyaos.connections.TokenTarget;
  if (options.connection !== undefined) {
    target = { connection: options.connection };
  } else if (options.appUserId !== undefined && options.connector !== undefined) {
    target = { connector: connectorId(options.connector), appUserId: options.appUserId, ...(options.label === undefined ? {} : { label: options.label }) };
  } else {
    throw new Error('Name what to disconnect: --connection <id>, or --app-user-id with --connector');
  }
  const client = await clientFor(options.apiUrl, deps);
  const result = await refusing(() => client.disconnect(target));
  for (const connection of result.connections ?? [result.connection]) {
    log(`Disconnected ${connection.id} (${connectorName(connection.connector)}, ${connection.account?.login ?? connection.account?.id ?? 'no account'}).`);
  }
  log(result.upstreamRevoked ? 'The upstream tokens were revoked too.' : 'The upstream did not confirm it revoked its tokens.');
  return result;
}
