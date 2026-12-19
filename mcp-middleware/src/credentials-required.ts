// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

import type { MCPMiddlewareOptions, UpgradeOptions } from './types.js';

/** What a caller refused for `credentialsRequired` is told unless `upgrade.message` says otherwise. */
export const DEFAULT_UPGRADE_MESSAGE =
  'This tool needs a verified agent: connect through HelixID (sign in with OAuth, or send a KYA-OS credential) instead of an API key';

/** The reason code a `credentialsRequired` refusal is audited with. */
export const CREDENTIALS_REQUIRED_REASON = 'credentials_required';

const MAX_UPGRADE_MESSAGE = 300;

/** Checks the `credentialsRequired` settings once, when the guard is built: a typo throws, never opens a tool. */
export function assertCredentialsPolicy(options: Pick<MCPMiddlewareOptions, 'credentialsRequired' | 'tools' | 'upgrade'>): { message: string; url?: string } {
  const flag = (where: string, value: unknown): void => {
    if (value !== undefined && typeof value !== 'boolean') throw new Error(`helixidMCPMiddleware: ${where} must be true or false`);
  };
  flag('credentialsRequired', options.credentialsRequired);
  for (const [name, tool] of Object.entries(options.tools ?? {})) flag(`tools.${name}.credentialsRequired`, tool?.credentialsRequired);
  return upgradeOf(options.upgrade);
}

function upgradeOf(upgrade: UpgradeOptions | undefined): { message: string; url?: string } {
  const message = upgrade?.message ?? DEFAULT_UPGRADE_MESSAGE;
  if (typeof message !== 'string' || message.trim().length === 0 || message.length > MAX_UPGRADE_MESSAGE) {
    throw new Error(`helixidMCPMiddleware: upgrade.message must be 1 to ${MAX_UPGRADE_MESSAGE} characters`);
  }
  if (upgrade?.url === undefined) return { message };
  let url: URL;
  try {
    url = new URL(upgrade.url);
  } catch {
    throw new Error(`helixidMCPMiddleware: upgrade.url is not a URL: ${upgrade.url}`);
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new Error(`helixidMCPMiddleware: upgrade.url must be http(s), got ${upgrade.url}`);
  return { message, url: upgrade.url };
}

/** Whether a call needs a verified agent: the tool's own setting, else the global one, else no. */
export function credentialsRequiredFor(options: Pick<MCPMiddlewareOptions, 'credentialsRequired' | 'tools'>, toolName: string | undefined): boolean {
  const own = toolName !== undefined && Object.hasOwn(options.tools ?? {}, toolName) ? options.tools![toolName]?.credentialsRequired : undefined;
  return own ?? options.credentialsRequired ?? false;
}
