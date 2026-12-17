#!/usr/bin/env node

import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  CliError,
  USAGE_TEXT,
  parseCliArgs,
  redactSecret,
  resolveTokenFromEnv,
  validateConfig,
  validateSourceRequest,
} from './cli-validation.mjs';

const MIN_NODE_MAJOR = 22;

/**
 * Optional environment variable holding the SHA-256 (lowercase hex) of the exact config file bytes a
 * caller reviewed, e.g. when the desktop GUI listed the sources. When set, the CLI refuses a config whose
 * bytes differ, so an alias cannot silently point at another destination between review and fetch.
 * When unset, the CLI behaves exactly as without it.
 */
export const EXPECTED_CONFIG_SHA256_ENV = 'FETCHER_EXPECTED_CONFIG_SHA256';
const CONFIG_DIGEST_PATTERN = /^[0-9a-f]{64}$/;

/**
 * Reads CLI version from package.json without static JSON import assertions.
 * @returns {string}
 */
function readPackageVersion() {
  const pkgUrl = new URL('../package.json', import.meta.url);
  const raw = readFileSync(pkgUrl, 'utf8');
  const pkg = JSON.parse(raw);
  return typeof pkg.version === 'string' ? pkg.version : '0.0.0';
}

/**
 * Reads the optional expected config digest from the environment.
 * @param {NodeJS.ProcessEnv} env
 * @returns {string | undefined}
 */
function readExpectedConfigDigest(env) {
  const value = env[EXPECTED_CONFIG_SHA256_ENV];
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== 'string' || !CONFIG_DIGEST_PATTERN.test(value)) {
    throw new CliError(
      `Environment variable ${EXPECTED_CONFIG_SHA256_ENV} must be a 64-character lowercase hex SHA-256 digest.`,
      { exitCode: 2 }
    );
  }
  return value;
}

/**
 * Loads and validates the trusted JSON configuration file. The file is read exactly once; when
 * `expectedSha256` is given, the SHA-256 of those same bytes must match before they are parsed.
 * @param {string} configPath
 * @param {string} cwd
 * @param {string} [expectedSha256]
 */
function loadTrustedConfig(configPath, cwd, expectedSha256) {
  const resolvedPath = path.resolve(cwd, configPath);
  let stats;
  try {
    stats = statSync(resolvedPath);
  } catch (err) {
    if (err && typeof err === 'object' && 'code' in err) {
      throw new CliError(`Unable to read config file '${resolvedPath}': ${err.code}`, { exitCode: 1 });
    }
    throw err;
  }

  if (!stats.isFile()) {
    throw new CliError(`Config path '${resolvedPath}' is not a regular file.`, { exitCode: 1 });
  }

  let rawBytes;
  try {
    rawBytes = readFileSync(resolvedPath);
  } catch (err) {
    throw new CliError(`Failed to read config file '${resolvedPath}': ${err instanceof Error ? err.message : String(err)}`, {
      exitCode: 1,
    });
  }

  // The digest is taken over the very bytes parsed below: the file is never read a second time.
  if (expectedSha256 !== undefined) {
    const actual = createHash('sha256').update(rawBytes).digest('hex');
    if (actual !== expectedSha256) {
      throw new CliError(
        `Config file '${resolvedPath}' changed since its sources were listed (SHA-256 mismatch). ` +
          'Reload the sources, review them, and fetch again.',
        { exitCode: 2 }
      );
    }
  }

  const rawText = rawBytes.toString('utf8');

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new CliError(
      `Invalid JSON in config file '${resolvedPath}': ${err instanceof Error ? err.message : String(err)}`,
      { exitCode: 2 }
    );
  }

  return validateConfig(parsed);
}

/**
 * Ensures workspace and workspace/staging exist as directories.
 * @param {string} workspaceArg
 * @param {string} cwd
 * @returns {string}
 */
function prepareWorkspace(workspaceArg, cwd) {
  const resolvedWorkspace = path.resolve(cwd, workspaceArg);
  const stagingDir = path.join(resolvedWorkspace, 'staging');

  for (const dirPath of [resolvedWorkspace, stagingDir]) {
    try {
      const existing = statSync(dirPath);
      if (!existing.isDirectory()) {
        throw new CliError(`Workspace path '${dirPath}' exists and is not a directory.`, { exitCode: 1 });
      }
    } catch (err) {
      if (err instanceof CliError) {
        throw err;
      }
      if (!err || typeof err !== 'object' || err.code !== 'ENOENT') {
        throw new CliError(
          `Unable to inspect workspace directory '${dirPath}': ${err instanceof Error ? err.message : String(err)}`,
          { exitCode: 1 }
        );
      }
    }
  }

  mkdirSync(stagingDir, { recursive: true });
  return resolvedWorkspace;
}

/**
 * Lazily imports the backend fetchArtifact implementation from ../src/fetch.mjs.
 * @returns {Promise<(params: {
 *   config: { sources: Record<string, { type: 'github'|'gitlab'|'raw'|'git', url: string, redirectHosts?: string[], username?: string }> },
 *   workspace: string,
 *   source: string,
 *   ref?: string,
 *   path?: string,
 *   asset?: string,
 *   sha256?: string,
 *   token?: string,
 * }) => Promise<unknown>>}
 */
async function loadBackendFetchArtifact() {
  const backendUrl = new URL('../src/fetch.mjs', import.meta.url);
  let backendModule;
  try {
    backendModule = await import(backendUrl.href);
  } catch (err) {
    if (err && typeof err === 'object' && err.code === 'ERR_MODULE_NOT_FOUND') {
      throw new CliError(
        "Backend module '../src/fetch.mjs' could not be found. Verify the backend module is installed alongside bin/.",
        { exitCode: 1 }
      );
    }
    throw err;
  }

  if (!backendModule || typeof backendModule.fetchArtifact !== 'function') {
    throw new CliError(
      "Backend module '../src/fetch.mjs' must export an async 'fetchArtifact' function.",
      { exitCode: 1 }
    );
  }

  return backendModule.fetchArtifact;
}

/**
 * Executes the CLI with injected I/O for testability.
 * @param {string[]} argv
 * @param {{
 *   cwd?: string,
 *   env?: NodeJS.ProcessEnv,
 *   stdout?: { write: (chunk: string) => void },
 *   stderr?: { write: (chunk: string) => void },
 * }} [io]
 * @returns {Promise<number>}
 */
export async function runCli(argv, io = {}) {
  const cwd = io.cwd ?? process.cwd();
  const env = io.env ?? process.env;
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;

  const nodeMajor = Number(process.versions.node.split('.')[0]);
  if (!Number.isFinite(nodeMajor) || nodeMajor < MIN_NODE_MAJOR) {
    stderr.write(`Error: Node.js ${MIN_NODE_MAJOR}+ is required (detected ${process.versions.node}).\n`);
    return 1;
  }

  /** @type {string | undefined} */
  let token;

  try {
    const args = parseCliArgs(argv);

    if (args.help) {
      stdout.write(USAGE_TEXT);
      return 0;
    }

    if (args.version) {
      stdout.write(`fetch-artifact v${readPackageVersion()}\n`);
      return 0;
    }

    const expectedConfigSha256 = readExpectedConfigDigest(env);
    const config = loadTrustedConfig(args.configPath, cwd, expectedConfigSha256);
    const sourceConfig = Object.hasOwn(config.sources, args.source) ? config.sources[args.source] : undefined;
    if (!sourceConfig) {
      const available = Object.keys(config.sources).join(', ');
      throw new CliError(
        `Unknown source alias '${args.source}'. Available sources in config: ${available}.`,
        { exitCode: 2 }
      );
    }

    const validatedRequest = validateSourceRequest({
      source: args.source,
      sourceConfig,
      ref: args.ref,
      path: args.path,
      asset: args.asset,
      sha256: args.sha256,
    });

    token = resolveTokenFromEnv({
      tokenEnv: args.tokenEnv,
      env,
    });

    const workspace = prepareWorkspace(args.workspacePath, cwd);
    const fetchArtifact = await loadBackendFetchArtifact();

    const entry = await fetchArtifact({
      config,
      workspace,
      source: args.source,
      ref: validatedRequest.ref,
      path: validatedRequest.path,
      asset: validatedRequest.asset,
      sha256: validatedRequest.sha256,
      token,
    });

    if (entry === undefined) {
      throw new Error('Backend fetchArtifact() returned undefined instead of a JSON-safe entry.');
    }

    let serialized;
    try {
      serialized = JSON.stringify(entry, null, 2);
    } catch (err) {
      throw new Error(
        `Backend fetchArtifact() returned a non-JSON-serializable value: ${err instanceof Error ? err.message : String(err)}`
      );
    }

    if (serialized === undefined) {
      throw new Error('Backend fetchArtifact() returned a value that did not serialize to JSON.');
    }

    if (token) {
      const jsonEscapedToken = JSON.stringify(token).slice(1, -1);
      if (serialized.includes(token) || serialized.includes(jsonEscapedToken)) {
        throw new Error('Refusing to output backend response containing the configured secret token.');
      }
    }

    stdout.write(`${serialized}\n`);
    return 0;
  } catch (err) {
    const rawMessage = err instanceof Error ? err.message : String(err);
    const safeMessage = redactSecret(rawMessage, token);
    stderr.write(`Error: ${safeMessage}\n`);
    if (err instanceof CliError && err.showUsageHint) {
      stderr.write('Run with --help for usage.\n');
    }
    return err instanceof CliError ? err.exitCode : 1;
  }
}

let isDirectExecution = false;
try {
  if (process.argv[1]) {
    isDirectExecution =
      realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  }
} catch {
  isDirectExecution = false;
}

if (isDirectExecution) {
  const exitCode = await runCli(process.argv.slice(2));
  process.exitCode = exitCode;
}
