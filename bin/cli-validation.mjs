import { parseArgs } from 'node:util';

export const VALID_SOURCE_TYPES = Object.freeze(['github', 'gitlab', 'raw', 'git']);

const VALID_TYPE_SET = new Set(VALID_SOURCE_TYPES);
const ALIAS_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const URL_SEGMENT_PATTERN = /^[A-Za-z0-9_.~-]+$/;
const HOSTNAME_PATTERN = /^[A-Za-z0-9.-]+$/;
const USERNAME_PATTERN = /^[A-Za-z0-9._-]{1,64}$/;
const SHA256_PATTERN = /^[0-9a-fA-F]{64}$/;
const SHA1_COMMIT_SHA_PATTERN = /^[0-9a-fA-F]{40}$/;
const SHA256_REF_PATTERN = /^[0-9a-fA-F]{64}$/;
const SHORT_COMMIT_SHA_PATTERN = /^[0-9a-fA-F]{4,39}$/;
const ENV_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;
const FORBIDDEN_REF_NAMES = new Set(['HEAD', 'FETCH_HEAD', 'ORIG_HEAD', 'MERGE_HEAD', 'CHERRY_PICK_HEAD']);
const FORBIDDEN_CONFIG_SECRET_KEYS = new Set([
  'token',
  'secret',
  'password',
  'passwd',
  'apikey',
  'api_key',
  'auth',
  'authorization',
  'credentials',
  'headers',
  'privatekey',
  'private_key',
]);

/**
 * Error thrown for invalid CLI arguments, configuration, or request constraints.
 */
export class CliError extends Error {
  /**
   * @param {string} message
   * @param {{ exitCode?: number, showUsageHint?: boolean }} [options]
   */
  constructor(message, options = {}) {
    super(message);
    this.name = 'CliError';
    this.exitCode = options.exitCode ?? 2;
    this.showUsageHint = options.showUsageHint ?? false;
  }
}

export const USAGE_TEXT = `Usage:
  fetch-artifact --config <file> --source <alias> [options]

Required:
  -c, --config <file>       Path to trusted JSON source configuration file
  -s, --source <alias>      Source alias defined in config.sources

Options:
  -w, --workspace <dir>     Trusted local workspace for staging/ and manifest.jsonl (default: ./workspace)
  -r, --ref <ref>           Git ref (plain tag or full 40-hex commit SHA; tag only for --asset)
  -p, --path <repo-path>    Repository-relative POSIX path (required for git; github/gitlab repo mode)
  -a, --asset <name>        Release asset filename (github/gitlab release mode; requires --sha256)
      --sha256 <hex>        Expected 64-character SHA-256 checksum (required for raw and --asset)
      --token-env <var>     Environment variable name holding an optional private API/Git token
  -h, --help                Show this help message and exit
  -v, --version             Show CLI version and exit

Source type rules:
  github | gitlab   Web repo root URL (no query/fragment/.git); (--path + --ref <40-hex SHA or tag>) OR (--asset + --ref <tag> + --sha256)
  raw               Exact HTTPS file URL (no query/fragment); requires --sha256 (forbids --ref, --path, --asset)
  git               HTTPS git repo URL (no query/fragment; requires git CLI); --path + --ref <40-hex SHA or tag> (forbids --asset; --sha256 optional)

Security notes:
  - Only pass reviewed, trusted configuration files to --config and trusted local directories to --workspace.
  - Config entries support optional 'redirectHosts' (bare hostnames) and, for 'git' sources, optional 'username'.
  - 64-hex commit SHAs, abbreviated SHAs, branch refs ('refs/...'), and 'HEAD' are rejected.
  - Tokens are read only when --token-env <var> is explicitly passed (never via CLI flags,
    config files, or automatic ambient environment variable fallbacks).
`;

/**
 * Checks whether a value is a non-null plain object.
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Parses and strictly validates CLI arguments without importing the backend.
 * @param {string[]} argv
 */
export function parseCliArgs(argv) {
  const optionsConfig = {
    config: { type: 'string', short: 'c' },
    workspace: { type: 'string', short: 'w' },
    source: { type: 'string', short: 's' },
    ref: { type: 'string', short: 'r' },
    path: { type: 'string', short: 'p' },
    asset: { type: 'string', short: 'a' },
    sha256: { type: 'string' },
    'token-env': { type: 'string' },
    help: { type: 'boolean', short: 'h' },
    version: { type: 'boolean', short: 'v' },
  };

  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      options: optionsConfig,
      strict: true,
      allowPositionals: false,
      tokens: true,
    });
  } catch (err) {
    if (err && typeof err === 'object' && 'code' in err) {
      if (err.code === 'ERR_PARSE_ARGS_UNKNOWN_OPTION' && String(err.message).includes('--token')) {
        throw new CliError(
          "Unknown option '--token'. Private API tokens must only be supplied via environment variables using '--token-env <VAR>'.",
          { showUsageHint: true }
        );
      }
      throw new CliError(err.message, { showUsageHint: true });
    }
    throw err;
  }

  const seenOptions = new Set();
  for (const token of parsed.tokens) {
    if (token.kind !== 'option') {
      continue;
    }
    if (seenOptions.has(token.name)) {
      throw new CliError(`Option '--${token.name}' cannot be specified more than once.`, {
        showUsageHint: true,
      });
    }
    seenOptions.add(token.name);

    if (token.name !== 'help' && token.name !== 'version') {
      if (typeof token.value !== 'string' || token.value.trim().length === 0) {
        throw new CliError(`Option '--${token.name}' requires a non-empty value.`, {
          showUsageHint: true,
        });
      }
    }
  }

  const values = parsed.values;

  if (values.help) {
    return { help: true, version: false };
  }
  if (values.version) {
    return { help: false, version: true };
  }

  if (!values.config) {
    throw new CliError("Missing required option '--config <file>'.", { showUsageHint: true });
  }
  if (!values.source) {
    throw new CliError("Missing required option '--source <alias>'.", { showUsageHint: true });
  }

  if (values['token-env'] !== undefined && !ENV_NAME_PATTERN.test(values['token-env'])) {
    throw new CliError(
      `Invalid '--token-env' variable name '${values['token-env']}'. Expected a valid environment variable identifier (e.g. MY_API_TOKEN).`
    );
  }

  return {
    help: false,
    version: false,
    configPath: values.config,
    workspacePath: values.workspace ?? './workspace',
    source: values.source,
    ref: values.ref,
    path: values.path,
    asset: values.asset,
    sha256: values.sha256,
    tokenEnv: values['token-env'],
  };
}

/**
 * @typedef {{
 *   type: 'github' | 'gitlab' | 'raw' | 'git',
 *   url: string,
 *   redirectHosts?: string[],
 *   username?: string,
 * }} ValidatedSourceConfig
 */

/**
 * Validates a parsed JSON configuration object.
 * @param {unknown} rawConfig
 * @returns {{ sources: Record<string, ValidatedSourceConfig> }}
 */
export function validateConfig(rawConfig) {
  if (!isPlainObject(rawConfig)) {
    throw new CliError('Invalid config: root JSON value must be an object.');
  }

  for (const key of Object.keys(rawConfig)) {
    if (key !== 'sources') {
      throw new CliError(`Invalid config: unexpected top-level property '${key}'. Only 'sources' is allowed.`);
    }
  }

  if (!isPlainObject(rawConfig.sources)) {
    throw new CliError("Invalid config: 'sources' must be a JSON object mapping source aliases to definitions.");
  }

  const sourceEntries = Object.entries(rawConfig.sources);
  if (sourceEntries.length === 0) {
    throw new CliError("Invalid config: 'sources' must define at least one source alias.");
  }

  /** @type {Record<string, ValidatedSourceConfig>} */
  const validatedSources = {};

  for (const [alias, definition] of sourceEntries) {
    if (!ALIAS_PATTERN.test(alias)) {
      throw new CliError(
        `Invalid config: source alias '${alias}' must match /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.`
      );
    }

    if (!isPlainObject(definition)) {
      throw new CliError(`Invalid config: source '${alias}' must be an object with 'type' and 'url'.`);
    }

    for (const key of Object.keys(definition)) {
      if (FORBIDDEN_CONFIG_SECRET_KEYS.has(key.toLowerCase())) {
        throw new CliError(
          `Invalid config: source '${alias}' must not contain '${key}'. Tokens and credentials must only be provided via environment variables.`
        );
      }
      if (key !== 'type' && key !== 'url' && key !== 'redirectHosts' && key !== 'username') {
        throw new CliError(`Invalid config: source '${alias}' has unsupported property '${key}'.`);
      }
    }

    if (typeof definition.type !== 'string' || !VALID_TYPE_SET.has(definition.type)) {
      throw new CliError(
        `Invalid config: source '${alias}' has invalid type '${String(definition.type)}'. Expected one of: ${VALID_SOURCE_TYPES.join(', ')}.`
      );
    }

    if (
      typeof definition.url !== 'string' ||
      definition.url.trim().length === 0 ||
      definition.url.length > 2048 ||
      /[\0-\x1f\x7f]/.test(definition.url)
    ) {
      throw new CliError(`Invalid config: source '${alias}' requires a non-empty 'url' string (<= 2048 chars, no control characters).`);
    }

    const sourceType = /** @type {'github'|'gitlab'|'raw'|'git'} */ (definition.type);
    validateSourceUrl(alias, sourceType, definition.url);

    /** @type {ValidatedSourceConfig} */
    const validatedEntry = {
      type: sourceType,
      url: definition.url,
    };

    if (definition.redirectHosts !== undefined) {
      if (!Array.isArray(definition.redirectHosts)) {
        throw new CliError(`Invalid config: source '${alias}' property 'redirectHosts' must be an array of bare hostnames.`);
      }
      const normalizedHosts = [];
      for (const host of definition.redirectHosts) {
        if (
          typeof host !== 'string' ||
          host.length === 0 ||
          host.length > 253 ||
          !HOSTNAME_PATTERN.test(host) ||
          host.startsWith('.') ||
          host.endsWith('.') ||
          host.includes('..')
        ) {
          throw new CliError(
            `Invalid config: source '${alias}' 'redirectHosts' must contain bare hostnames only (no schemes, paths, ports, or wildcards).`
          );
        }
        normalizedHosts.push(host.toLowerCase());
      }
      validatedEntry.redirectHosts = normalizedHosts;
    }

    if (definition.username !== undefined) {
      if (sourceType !== 'git') {
        throw new CliError(`Invalid config: source '${alias}' only supports 'username' when type is 'git'.`);
      }
      if (typeof definition.username !== 'string' || !USERNAME_PATTERN.test(definition.username)) {
        throw new CliError(
          `Invalid config: source '${alias}' 'username' must be 1-64 characters matching /^[A-Za-z0-9._-]{1,64}$/.`
        );
      }
      validatedEntry.username = definition.username;
    }

    validatedSources[alias] = validatedEntry;
  }

  return { sources: validatedSources };
}

/**
 * Validates a source URL against its source type constraints.
 * @param {string} alias
 * @param {'github'|'gitlab'|'raw'|'git'} type
 * @param {string} rawUrl
 */
function validateSourceUrl(alias, type, rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new CliError(`Invalid config: source '${alias}' has a malformed URL.`);
  }

  if (parsed.protocol !== 'https:') {
    throw new CliError(
      `Invalid config: source '${alias}' must use an 'https://' URL (got '${parsed.protocol}').`
    );
  }

  if (parsed.username !== '' || parsed.password !== '') {
    throw new CliError(
      `Invalid config: source '${alias}' URL must not embed credentials. Provide tokens via environment variables only.`
    );
  }

  if (!parsed.hostname) {
    throw new CliError(`Invalid config: source '${alias}' URL must include a hostname.`);
  }

  if (parsed.hash !== '' || rawUrl.includes('#')) {
    throw new CliError(`Invalid config: source '${alias}' URL must not include a '#' fragment.`);
  }

  if (parsed.search !== '' || rawUrl.includes('?')) {
    throw new CliError(
      `Invalid config: ${type} source '${alias}' URL must not contain query parameters.`
    );
  }

  if (type === 'raw') {
    if (parsed.pathname === '/' || parsed.pathname.endsWith('/')) {
      throw new CliError(
        `Invalid config: raw source '${alias}' must point to an exact HTTPS file URL (cannot end with '/').`
      );
    }
    return;
  }

  const segments = parsed.pathname.replace(/\/+$/, '').split('/').slice(1);
  if (segments.length === 0 || segments.some((s) => !URL_SEGMENT_PATTERN.test(s) || s === '.' || s === '..')) {
    throw new CliError(
      `Invalid config: ${type} source '${alias}' URL must be a valid repository URL path.`
    );
  }

  if (type === 'github') {
    if (segments.length !== 2) {
      throw new CliError(
        `Invalid config: github source '${alias}' URL must have exactly owner and repository path segments (https://host/owner/repo).`
      );
    }
    if (segments[1].endsWith('.git')) {
      throw new CliError(
        `Invalid config: github source '${alias}' must be a web repository root URL without '.git' (use type 'git' for .git URLs).`
      );
    }
    return;
  }

  if (type === 'gitlab') {
    if (segments.length < 2) {
      throw new CliError(
        `Invalid config: gitlab source '${alias}' URL must include at least group and project path segments.`
      );
    }
    if (segments.includes('-')) {
      throw new CliError(
        `Invalid config: gitlab source '${alias}' must be the web repository root URL, not a subpath containing '/-/'.`
      );
    }
    if (segments.at(-1).endsWith('.git')) {
      throw new CliError(
        `Invalid config: gitlab source '${alias}' must be a web repository root URL without '.git' (use type 'git' for .git URLs).`
      );
    }
  }
}

/**
 * Validates and normalizes an optional SHA-256 hex digest.
 * @param {string | undefined} sha256
 * @param {{ required: boolean, context: string }} options
 * @returns {string | undefined}
 */
function validateSha256(sha256, { required, context }) {
  if (sha256 === undefined) {
    if (required) {
      throw new CliError(`Missing required '--sha256 <64-hex>' for ${context}.`);
    }
    return undefined;
  }

  if (!SHA256_PATTERN.test(sha256)) {
    throw new CliError(
      `Invalid '--sha256' value '${sha256}': expected exactly 64 hexadecimal characters (without any 'sha256:' prefix).`
    );
  }

  return sha256.toLowerCase();
}

/**
 * Validates a repository-relative path.
 * @param {string} repoPath
 */
function validateRepoPath(repoPath) {
  if (repoPath.length === 0 || repoPath.length > 1024) {
    throw new CliError("Invalid '--path': path must be between 1 and 1024 characters.");
  }
  if (/[\0-\x1f\x7f]/.test(repoPath)) {
    throw new CliError("Invalid '--path': control characters are not allowed.");
  }
  if (repoPath.includes('\\')) {
    throw new CliError("Invalid '--path': use forward slashes ('/') rather than backslashes.");
  }
  if (repoPath.startsWith('/') || /^[A-Za-z]:/.test(repoPath)) {
    throw new CliError("Invalid '--path': path must be relative to the repository root (no leading '/' or drive prefix).");
  }

  const segments = repoPath.split('/');
  for (const segment of segments) {
    if (segment === '' || segment === '.' || segment === '..') {
      throw new CliError(
        `Invalid '--path' '${repoPath}': empty segments, '.', and '..' path traversal are not allowed.`
      );
    }
    if (segment.toLowerCase() === '.git') {
      throw new CliError(`Invalid '--path' '${repoPath}': path must not address '.git'.`);
    }
  }
  if (segments[0].startsWith(':') || /[*?[\]]/.test(repoPath)) {
    throw new CliError(`Invalid '--path' '${repoPath}': pathspec magic and globs are not allowed.`);
  }
}

/**
 * Validates a release asset filename.
 * @param {string} asset
 */
function validateAssetName(asset) {
  if (asset.length === 0 || asset.length > 255) {
    throw new CliError("Invalid '--asset': asset name must be between 1 and 255 characters.");
  }
  if (/[\0-\x1f\x7f]/.test(asset)) {
    throw new CliError("Invalid '--asset': control characters are not allowed.");
  }
  if (asset.includes('/') || asset.includes('\\') || asset === '.' || asset === '..') {
    throw new CliError(
      `Invalid '--asset' '${asset}': expected a plain asset filename without path separators or '.'/'..'.`
    );
  }
}

/**
 * Validates a git ref (40-hex commit SHA or plain tag) according to source mode.
 * @param {string} ref
 * @param {'github-gitlab-path' | 'github-gitlab-asset' | 'git'} mode
 */
function validateRef(ref, mode) {
  if (typeof ref !== 'string' || ref.length === 0 || ref.length > 200) {
    throw new CliError("Invalid '--ref': ref must be between 1 and 200 characters.");
  }
  if (/[\s\0-\x1f\x7f]/.test(ref)) {
    throw new CliError("Invalid '--ref': whitespace and control characters are not allowed.");
  }
  if (ref.startsWith('-')) {
    throw new CliError("Invalid '--ref': ref must not start with '-'.");
  }
  if (ref.startsWith('/') || ref.endsWith('/')) {
    throw new CliError("Invalid '--ref': ref must not start or end with '/'.");
  }
  if (ref.endsWith('.')) {
    throw new CliError("Invalid '--ref': ref must not end with '.'.");
  }
  if (ref.includes('..') || ref.includes('//') || ref.includes('@{') || /[\\~^:?*[]/.test(ref) || ref.endsWith('.lock')) {
    throw new CliError(`Invalid '--ref' '${ref}': contains disallowed git ref syntax.`);
  }
  if (ref.split('/').some((s) => s.startsWith('.') || s.endsWith('.lock'))) {
    throw new CliError(`Invalid '--ref' '${ref}': path segments must not start with '.' or end with '.lock'.`);
  }
  if (FORBIDDEN_REF_NAMES.has(ref.toUpperCase())) {
    throw new CliError(`Invalid '--ref' '${ref}': symbolic HEAD refs are not allowed.`);
  }
  if (/^refs\//i.test(ref)) {
    throw new CliError(
      `Invalid '--ref' '${ref}': qualified 'refs/...' names (such as branch refs 'refs/heads/...') are not allowed; specify a plain tag or full 40-character commit SHA.`
    );
  }
  if (SHORT_COMMIT_SHA_PATTERN.test(ref)) {
    throw new CliError(
      `Invalid '--ref' '${ref}': abbreviated commit SHAs are not allowed; specify a full 40-character hex commit SHA or a plain tag.`
    );
  }
  if (SHA256_REF_PATTERN.test(ref)) {
    throw new CliError(
      `Invalid '--ref' '${ref}': 64-character hex commit SHAs are not supported; specify a full 40-character hex commit SHA or a plain tag.`
    );
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9._+/-]*$/.test(ref)) {
    throw new CliError(`Invalid '--ref' '${ref}': ref must be a full 40-character commit SHA or a plain tag name.`);
  }

  if (mode === 'github-gitlab-asset' && SHA1_COMMIT_SHA_PATTERN.test(ref)) {
    throw new CliError(
      `Invalid '--ref' '${ref}': release asset downloads require a release tag, not a commit SHA.`
    );
  }
}

/**
 * Validates request parameters against the selected source configuration.
 * @param {{
 *   source: string,
 *   sourceConfig: ValidatedSourceConfig,
 *   ref?: string,
 *   path?: string,
 *   asset?: string,
 *   sha256?: string,
 * }} input
 */
export function validateSourceRequest({ source, sourceConfig, ref, path, asset, sha256 }) {
  const { type } = sourceConfig;

  if (type === 'raw') {
    if (ref !== undefined) {
      throw new CliError(`Option '--ref' is not allowed for 'raw' source '${source}'.`);
    }
    if (path !== undefined) {
      throw new CliError(`Option '--path' is not allowed for 'raw' source '${source}'.`);
    }
    if (asset !== undefined) {
      throw new CliError(`Option '--asset' is not allowed for 'raw' source '${source}'.`);
    }
    const normalizedSha = validateSha256(sha256, {
      required: true,
      context: `raw source '${source}'`,
    });
    return { ref: undefined, path: undefined, asset: undefined, sha256: normalizedSha };
  }

  if (type === 'git') {
    if (asset !== undefined) {
      throw new CliError(`Option '--asset' is not allowed for 'git' source '${source}'.`);
    }
    if (path === undefined) {
      throw new CliError(`Missing required '--path <repo-path>' for 'git' source '${source}'.`);
    }
    if (ref === undefined) {
      throw new CliError(`Missing required '--ref <ref>' for 'git' source '${source}'.`);
    }
    validateRepoPath(path);
    validateRef(ref, 'git');
    const normalizedSha = validateSha256(sha256, {
      required: false,
      context: `git source '${source}'`,
    });
    return { ref, path, asset: undefined, sha256: normalizedSha };
  }

  // github or gitlab
  if (path !== undefined && asset !== undefined) {
    throw new CliError(
      `Options '--path' and '--asset' are mutually exclusive for ${type} source '${source}'.`
    );
  }
  if (path === undefined && asset === undefined) {
    throw new CliError(
      `Source '${source}' (${type}) requires either '--path <repo-path>' or '--asset <name>' with '--ref'.`
    );
  }
  if (ref === undefined) {
    throw new CliError(`Missing required '--ref' for ${type} source '${source}'.`);
  }

  if (asset !== undefined) {
    validateAssetName(asset);
    validateRef(ref, 'github-gitlab-asset');
    const normalizedSha = validateSha256(sha256, {
      required: true,
      context: `${type} release asset '${asset}'`,
    });
    return { ref, path: undefined, asset, sha256: normalizedSha };
  }

  // path !== undefined
  validateRepoPath(path);
  validateRef(ref, 'github-gitlab-path');
  const normalizedSha = validateSha256(sha256, {
    required: false,
    context: `${type} source '${source}'`,
  });
  return { ref, path, asset: undefined, sha256: normalizedSha };
}

/**
 * Resolves an optional private API token strictly from the environment variable
 * named by `--token-env`. Never falls back to ambient environment variables,
 * CLI args, or config files so secrets cannot be forwarded to unrelated hosts.
 * @param {{
 *   tokenEnv?: string,
 *   env?: NodeJS.ProcessEnv,
 * }} input
 * @returns {string | undefined}
 */
export function resolveTokenFromEnv({ tokenEnv, env = process.env }) {
  if (tokenEnv === undefined) {
    return undefined;
  }

  if (!ENV_NAME_PATTERN.test(tokenEnv)) {
    throw new CliError(`Invalid environment variable name '${tokenEnv}'.`);
  }

  const raw = env[tokenEnv];
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    throw new CliError(
      `Environment variable '${tokenEnv}' specified by '--token-env' is unset or empty.`
    );
  }

  return raw.trim();
}

/**
 * Redacts every occurrence of a non-empty secret token (including 1-3 character tokens)
 * from text before writing diagnostics.
 * @param {string} text
 * @param {string | undefined} secret
 * @returns {string}
 */
export function redactSecret(text, secret) {
  if (typeof secret !== 'string' || secret.length === 0) {
    return text;
  }
  return String(text).split(secret).join('[REDACTED]');
}
