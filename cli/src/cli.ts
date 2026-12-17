import { Command, InvalidArgumentError } from 'commander';
import { runAgentOnboard } from './commands/agent.js';
import { runDidCreate } from './commands/did.js';
import { runIssuerInit } from './commands/issuer.js';
import { runCustodyTake, runInit } from './commands/init.js';
import { DEFAULT_CONNECT_API_URL, parseTimeoutSeconds, runConnect, runConnectionsDisconnect, runConnectionsList } from './commands/connect.js';
import { runRevoke } from './commands/revoke.js';
import { runStatusListCreate } from './commands/status-list.js';
import { runVcIssue } from './commands/vc.js';
import { runWalletInspect } from './commands/wallet.js';

export function createProgram(): Command {
  const program = new Command('helix')
    .description('HelixID CLI for Platform Operator setup')
    .version('0.1.0');

  // did <subcommands>
  const did = program.command('did').description('DID commands');
  did
    .command('create')
    .description('Create a new DID and wallet (did:web also creates its initial status list)')
    .requiredOption('--method <method>', 'DID method: web or hedera')
    .option('--domain <domain>', 'Domain for did:web (required for web method)')
    .option('--network <network>', 'Hedera network: testnet, previewnet, or mainnet', 'testnet')
    .requiredOption('--wallet <path>', 'Path to encrypted wallet file')
    .option('--no-status-list', 'Skip creating the initial status list (did:web only)')
    .option(
      '--status-list-length <bits>',
      'Status list capacity in bits (did:web only)',
      (value) => Number.parseInt(value, 10),
    )
    .option(
      '--status-list-output <path>',
      'Status list output file path (default: status-list.json next to the wallet file)',
    )
    .option(
      '--status-list-base-url <url>',
      'Public URL where the status list will be served (default: https://<domain>/.well-known/helix-status-list.json)',
    )
    .action(async (options) => {
      await runDidCreate({
        method: options.method,
        domain: options.domain,
        network: options.network,
        wallet: options.wallet,
        statusList: options.statusList,
        statusListLength: options.statusListLength,
        statusListOutput: options.statusListOutput,
        statusListBaseUrl: options.statusListBaseUrl,
      });
    });

  // issuer <subcommands>
  const issuer = program.command('issuer').description('Issuer commands');
  issuer
    .command('init')
    .description('Verify issuer wallet is ready')
    .requiredOption('--wallet <path>', 'Path to issuer wallet file')
    .action(async (options) => {
      await runIssuerInit({ wallet: options.wallet });
    });

  // status-list <subcommands>
  const statusList = program.command('status-list').description('Status list commands');
  statusList
    .command('create')
    .description('Create a signed BitstringStatusList credential file')
    .requiredOption('--length <bits>', 'Status list capacity in bits', (value) =>
      Number.parseInt(value, 10),
    )
    .requiredOption('--output <path>', 'Output file path')
    .requiredOption('--base-url <url>', 'Public URL where the status list will be served')
    .requiredOption('--wallet <path>', 'Path to issuer wallet file')
    .action(async (options) => {
      await runStatusListCreate({
        length: options.length,
        output: options.output,
        baseUrl: options.baseUrl,
        wallet: options.wallet,
      });
    });

  // vc <subcommands>
  const vc = program.command('vc').description('VC commands');
  vc.command('issue')
    .description('Issue a HelixAgentCredential to an agent DID')
    .requiredOption('--agent-did <did>', 'Agent DID')
    .requiredOption('--scopes <scopes>', 'Comma-separated privilege scopes')
    .requiredOption('--expires <duration>', 'Validity duration (e.g. 90d, 24h)')
    .requiredOption('--status-list <path>', 'Path to status list JSON file')
    .requiredOption('--base-url <url>', 'Public status list URL')
    .requiredOption('--wallet <path>', 'Path to issuer wallet file')
    .option('--output <path>', 'Output VC file path (stdout if omitted)')
    .option(
      '--max-delegation-depth <depth>',
      'Max delegation depth',
      (value) => Number.parseInt(value, 10),
      1,
    )
    .action(async (options) => {
      await runVcIssue({
        agentDid: options.agentDid,
        scopes: options.scopes,
        expires: options.expires,
        statusList: options.statusList,
        baseUrl: options.baseUrl,
        wallet: options.wallet,
        output: options.output,
        maxDelegationDepth: options.maxDelegationDepth,
      });
    });

  // revoke
  program
    .command('revoke')
    .description('Revoke a credential by flipping its status list bit')
    .requiredOption('--vc-id <vcId>', 'VC ID to revoke')
    .requiredOption('--status-list <path>', 'Path to status list JSON file')
    .requiredOption('--wallet <path>', 'Path to issuer wallet file')
    .action(async (options) => {
      await runRevoke({
        vcId: options.vcId,
        statusList: options.statusList,
        wallet: options.wallet,
      });
    });

  // agent <subcommands>
  const agent = program.command('agent').description('Agent commands');
  agent
    .command('onboard')
    .description(
      'Onboard an agent using an enrollment token (minted via the console or POST /v1/enrollment-tokens) — server-side keygen, no wallet file',
    )
    .requiredOption('--token <token>', 'Enrollment token')
    .option(
      '--api-url <url>',
      'Helix API base URL',
      process.env.HELIX_API_URL ?? process.env.API_BASE_URL ?? 'http://localhost:3000',
    )
    .option('--domains <domains>', 'Comma-separated domains this agent will call')
    .action(async (options) => {
      await runAgentOnboard({
        token: options.token,
        apiUrl: options.apiUrl,
        domains: options.domains,
      });
    });

  // KYA-OS story F-3: self-custody onboarding and custody changes.
  const apiUrlDefault = process.env.HELIX_API_URL ?? process.env.API_BASE_URL ?? 'http://localhost:3000';
  program
    .command('init')
    .description('Self-custody onboarding: generate the agent key here, register only its public half, write did.json and card.json')
    .requiredOption('--token <token>', 'Enrollment token from the console (POST /v1/agents with keyCustody self)')
    .requiredOption('--out <dir>', 'Directory for did.json, card.json, signing-key.env and helix-agent.json')
    .option('--api-url <url>', 'Helix API base URL', apiUrlDefault)
    .option('--did <did>', 'Own hosting: the did:web you expect the token to be for')
    .option('--kid <fragment>', 'Verification-method fragment for the new key (default key-1)')
    .option('--no-activate', 'Own hosting: do not check resolution or activate yet')
    .option('--env-var <name>', 'Variable name signing-key.env sets', 'HELIX_SIGNING_KEY')
    .action(async (options) => {
      await runInit({
        token: options.token,
        out: options.out,
        apiUrl: options.apiUrl,
        did: options.did,
        kid: options.kid,
        activate: options.activate,
        envVar: options.envVar,
      });
    });
  const custodyCmd = program.command('custody').description('Custody commands');
  custodyCmd
    .command('take')
    .description('Change a custodial agent, service or owner to self-custody (a key rotation; the new key is generated here)')
    .requiredOption('--did <did>', 'The DID whose custody changes')
    .requiredOption('--out <dir>', 'Directory for the new signing-key.env')
    .option('--api-url <url>', 'Helix API base URL', apiUrlDefault)
    .option('--api-key <key>', 'Enterprise account API key', process.env.HELIX_API_KEY)
    .option('--admin-key <key>', 'Admin API key (self-hosted)', process.env.HELIX_ADMIN_API_KEY)
    .option('--subject <kind>', 'agent, service or owner', 'agent')
    .option('--overlap <seconds>', 'How long both keys stay in the DID document', (value) => Number.parseInt(value, 10))
    .action(async (options) => {
      await runCustodyTake({
        did: options.did,
        out: options.out,
        apiUrl: options.apiUrl,
        apiKey: options.apiKey,
        adminKey: options.adminKey,
        subject: options.subject,
        overlap: options.overlap,
      });
    });

  const timeoutOption = (value: string): number => {
    try {
      return parseTimeoutSeconds(value);
    } catch (error) {
      throw new InvalidArgumentError((error as Error).message);
    }
  };
  // connect, connections <subcommands>: run as the agent (HELIX_AGENT_DID with HELIX_API_KEY, or HELIX_SIGNING_KEY).
  const connectApiUrl = process.env.HELIX_API_URL ?? DEFAULT_CONNECT_API_URL;
  program
    .command('connect')
    .description('Check a GitHub connection end to end: print the consent link (or "already connected"), wait for the user, then make one GitHub call with a read-only token (never printed)')
    .argument('<connector>', 'github (Helix\'s GitHub App)')
    .requiredOption('--repo <owner/repo>', 'The repository to ask for')
    .option('--access <level>', 'read, or write (read and write)', 'read')
    .option('--with <list>', 'More permissions in the repository, comma-separated: pulls, issues (read and write), issues:read, checks, workflows (needs --access write)')
    .requiredOption('--app-user-id <id>', "Your app's own id for the person (Helix creates no account for them)")
    .option('--label <label>', 'Which of the person\'s GitHub accounts, when they link several')
    .option('--return-url <url>', "Where Helix sends the person afterwards: one of the agent's allowed return URLs")
    .option('--api-url <url>', 'Helix API base URL', connectApiUrl)
    .option('--timeout <seconds>', 'How long to wait for the person, in whole seconds', timeoutOption, 600)
    .action(async (connector: string, options) => {
      await runConnect({
        connector,
        repo: options.repo,
        access: options.access,
        with: options.with,
        appUserId: options.appUserId,
        label: options.label,
        returnUrl: options.returnUrl,
        apiUrl: options.apiUrl,
        timeout: options.timeout,
      });
    });
  const connectionsCmd = program.command('connections').description("A person's connections held by this agent");
  connectionsCmd
    .command('list')
    .description("List the person's connections (active, or still being linked)")
    .requiredOption('--app-user-id <id>', "Your app's own id for the person")
    .option('--connector <name>', 'Only this connector, e.g. github')
    .option('--api-url <url>', 'Helix API base URL', connectApiUrl)
    .action(async (options) => {
      await runConnectionsList({ appUserId: options.appUserId, connector: options.connector, apiUrl: options.apiUrl });
    });
  connectionsCmd
    .command('disconnect')
    .description("Disconnect: Helix revokes the person's grants and the upstream tokens")
    .option('--app-user-id <id>', "Your app's own id for the person")
    .option('--connector <name>', 'The connector, e.g. github')
    .option('--label <label>', 'Which account, when the person linked several')
    .option('--connection <id>', 'One connection by id, in place of --app-user-id and --connector')
    .option('--api-url <url>', 'Helix API base URL', connectApiUrl)
    .action(async (options) => {
      await runConnectionsDisconnect({
        appUserId: options.appUserId,
        connector: options.connector,
        label: options.label,
        connection: options.connection,
        apiUrl: options.apiUrl,
      });
    });

  // wallet <subcommands>
  const walletCmd = program.command('wallet').description('Wallet commands');
  walletCmd
    .command('inspect')
    .description('Inspect wallet contents (never prints private key)')
    .requiredOption('--wallet <path>', 'Path to wallet file')
    .action(async (options) => {
      await runWalletInspect({ wallet: options.wallet });
    });

  return program;
}

export async function runCli(argv: string[]): Promise<void> {
  const program = createProgram();
  await program.parseAsync(argv);
}
