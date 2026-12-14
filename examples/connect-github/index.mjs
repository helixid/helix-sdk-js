// Connect a user's GitHub through Helix, then clone one repository with a token Helix mints.
// Env: HELIX_AGENT_DID and HELIX_API_KEY (from the console), REPO (owner/repo), APP_USER_ID.
import { execFileSync } from 'node:child_process';
import { HelixCustodialSigner, kyaos } from '@helixid/sdk-js';

const { connections } = kyaos;
const repo = process.env.REPO ?? 'octo-org/website';
const appUserId = process.env.APP_USER_ID ?? 'u_42'; // your app's own id for the person
const helix = connections.createConnectionsClient({
  helixUrl: process.env.HELIX_API_URL ?? 'https://api.helixid.dev',
  signer: new HelixCustodialSigner(), // reads HELIX_AGENT_DID and HELIX_API_KEY
});
const scope = connections.repoScope('read', repo);

try {
  // 1. Ask for read access to one repository. Already connected: no link, nothing for the user to do.
  const started = await helix.connect({ connector: 'github-app', scopes: [scope], appUserId });
  if (started.outcome === 'already_connected') console.log('Already connected.');
  else console.log(`Open this link to connect GitHub (until ${started.expiresAt}):\n  ${started.authorizationUrl}`);

  // 2. Wait while the user approves on Helix and signs in at GitHub.
  const connection = await helix.waitUntilActive(started);

  // 3. One getToken per action. The token goes to git in a per-command header: never in a URL, a file or a log.
  const { accessToken } = await helix.getToken({ connection: connection.id }, { scope: [scope] });
  const env = { ...process.env, ...connections.gitEnv(accessToken) };
  execFileSync('git', ['clone', '--depth=1', `https://github.com/${repo}.git`], { stdio: 'inherit', env });
  console.log(`Cloned ${repo} as ${connection.account?.login ?? 'the user'}.`);
} catch (error) {
  if (!(error instanceof connections.ConnectionFlowError)) throw error;
  // A refusal says why, and where the agent's owner fixes it in the console.
  console.error(`Helix refused: ${error.message} (${error.helixCode ?? error.reason})`);
  if (error.fixUrl) console.error(`Fix it here: ${error.fixUrl}`);
  process.exitCode = 1;
}
