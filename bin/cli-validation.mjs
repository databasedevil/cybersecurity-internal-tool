import { parseArgs } from 'node:util';

export const VALID_SOURCE_TYPES = Object.freeze(['github', 'gitlab', 'raw', 'git']);

const VALID_TYPE_SET = new Set(VALID_SOURCE_TYPES);
const ALIAS_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const SHA256_PATTERN = /^[0-9a-fA-F]{64}$/;
const FULL_COMMIT_SHA_PATTERN = /^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$/;
const SHORT_COMMIT_SHA_PATTERN = /^[0-9a-fA-F]{7,39}$/;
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
  -w, --workspace <dir>     Workspace directory for staging/ and manifest.jsonl (default: ./workspace)
  -r, --ref <ref>           Git ref (tag or full commit SHA for github/gitlab; ref for git)
  -p, --path <repo-path>    Repository-relative path (required for git; github/gitlab repo mode)
  -a, --asset <name>        Release asset filename (github/gitlab release mode; requires --sha256)
      --sha256 <hex>        Expected 64-character SHA-256 checksum (required for raw and --asset)
      --token-env <var>     Environment variable name holding an optional private API token
  -h, --help                Show this help message and exit
  -v, --version             Show CLI version and exit

Source type rules:
  github | gitlab   Web repo root URL; pass (--path + --ref [full SHA or tag]) OR (--asset + --ref <tag> + --sha256)
  raw               Exact HTTPS file URL; requires --sha256 (forbids --ref, --path, --asset)
  git               HTTPS git repo URL; requires --path + --ref (forbids --asset; --sha256 optional)

Security notes:
  - Only pass reviewed, trusted configuration files to --config.
  - Tokens are read from environment variables only (never via CLI flags or config files).
    Default env vars checked when --token-env is omitted:
      ARTIFACT_TOKEN (any type), GITHUB_TOKEN / GH_TOKEN (github), GITLAB_TOKEN / GL_TOKEN (gitlab).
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
          "Unknown option '--token'. Private API tokens must only be supplied via environment variables (e.g. --token-env <VAR> or ARTIFACT_TOKEN).",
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
 * Validates a parsed JSON configuration object.
 * @param {unknown} rawConfig
 * @returns {{ sources: Record<string, { type: 'github'|'gitlab'|'raw'|'git', url: string }> }}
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

  /** @type {Record<string, { type: 'github'|'gitlab'|'raw'|'git', url: string }>} */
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
      if (key !== 'type' && key !== 'url') {
        throw new CliError(`Invalid config: source '${alias}' has unsupported property '${key}'.`);
      }
    }

    if (typeof definition.type !== 'string' || !VALID_TYPE_SET.has(definition.type)) {
      throw new CliError(
        `Invalid config: source '${alias}' has invalid type '${String(definition.type)}'. Expected one of: ${VALID_SOURCE_TYPES.join(', ')}.`
      );
    }

    if (typeof definition.url !== 'string' || definition.url.trim().length === 0) {
      throw new CliError(`Invalid config: source '${alias}' requires a non-empty 'url' string.`);
    }

    validateSourceUrl(alias, /** @type {'github'|'gitlab'|'raw'|'git'} */ (definition.type), definition.url);

    validatedSources[alias] = {
      type: /** @type {'github'|'gitlab'|'raw'|'git'} */ (definition.type),
      url: definition.url,
    };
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
    throw new CliError(`Invalid config: source '${alias}' has malformed URL '${rawUrl}'.`);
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

  if (parsed.hash !== '') {
    throw new CliError(`Invalid config: source '${alias}' URL must not include a '#' fragment.`);
  }

  if (type === 'raw') {
    if (parsed.pathname === '/' || parsed.pathname.endsWith('/')) {
      throw new CliError(
        `Invalid config: raw source '${alias}' must point to an exact HTTPS file URL (cannot end with '/').`
      );
    }
    return;
  }

  if (parsed.search !== '') {
    throw new CliError(
      `Invalid config: ${type} source '${alias}' URL must not contain query parameters.`
    );
  }

  const segments = parsed.pathname.split('/').filter(Boolean);
  if (segments.length < 2) {
    throw new CliError(
      `Invalid config: ${type} source '${alias}' URL must include at least owner and repository path segments.`
    );
  }

  if (type === 'github' || type === 'gitlab') {
    if (parsed.pathname.endsWith('.git')) {
      throw new CliError(
        `Invalid config: ${type} source '${alias}' must be a web repository root URL without '.git' (use type 'git' for .git URLs).`
      );
    }
    if (
      segments.length > 2 &&
      ['blob', 'tree', 'raw', 'releases', 'commit', 'archive', '-'].includes(segments[2])
    ) {
      throw new CliError(
        `Invalid config: ${type} source '${alias}' must be the web repository root URL, not a subpath like '/${segments[2]}/...'.`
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
  if (/[\0-\x1f\x7f]/.test(repoPath)) {
    throw new CliError("Invalid '--path': control characters are not allowed.");
  }
  if (repoPath.includes('\\')) {
    throw new CliError("Invalid '--path': use forward slashes ('/') rather than backslashes.");
  }
  if (repoPath.startsWith('/')) {
    throw new CliError("Invalid '--path': path must be relative to the repository root (no leading '/').");
  }

  const segments = repoPath.split('/');
  for (const segment of segments) {
    if (segment === '' || segment === '.' || segment === '..') {
      throw new CliError(
        `Invalid '--path' '${repoPath}': empty segments, '.', and '..' path traversal are not allowed.`
      );
    }
  }
}

/**
 * Validates a release asset filename.
 * @param {string} asset
 */
function validateAssetName(asset) {
  if (/[\0-\x1f\x7f]/.test(asset)) {
    throw new CliError("Invalid '--asset': control characters are not allowed.");
  }
  if (asset.includes('/') || asset.includes('\\') || asset === '.' || asset === '..' || asset.includes('..')) {
    throw new CliError(
      `Invalid '--asset' '${asset}': expected a plain asset filename without path separators or '..'.`
    );
  }
}

/**
 * Validates a git ref or tag/commit SHA according to source mode.
 * @param {string} ref
 * @param {'github-gitlab-path' | 'github-gitlab-asset' | 'git'} mode
 */
function validateRef(ref, mode) {
  if (/[\s\0-\x1f\x7f]/.test(ref)) {
    throw new CliError("Invalid '--ref': whitespace and control characters are not allowed.");
  }
  if (ref.startsWith('-')) {
    throw new CliError("Invalid '--ref': ref must not start with '-'.");
  }
  if (ref.startsWith('/') || ref.endsWith('/')) {
    throw new CliError("Invalid '--ref': ref must not start or end with '/'.");
  }
  if (ref.includes('..') || ref.includes('//') || ref.includes('@{') || /[\\~^:?*[]/.test(ref) || ref.endsWith('.lock')) {
    throw new CliError(`Invalid '--ref' '${ref}': contains disallowed git ref syntax.`);
  }
  if (FORBIDDEN_REF_NAMES.has(ref.toUpperCase())) {
    throw new CliError(`Invalid '--ref' '${ref}': symbolic HEAD refs are not allowed.`);
  }

  if (mode === 'github-gitlab-path' || mode === 'github-gitlab-asset') {
    if (ref.startsWith('refs/heads/')) {
      throw new CliError(
        `Invalid '--ref' '${ref}': branch refs ('refs/heads/...') are not allowed for github/gitlab; specify a tag or full commit SHA.`
      );
    }
    if (SHORT_COMMIT_SHA_PATTERN.test(ref)) {
      throw new CliError(
        `Invalid '--ref' '${ref}': abbreviated commit SHAs are not allowed; specify a full 40/64-character commit SHA or a release tag.`
      );
    }
  }

  if (mode === 'github-gitlab-asset' && FULL_COMMIT_SHA_PATTERN.test(ref)) {
    throw new CliError(
      `Invalid '--ref' '${ref}': release asset downloads require a release tag, not a commit SHA.`
    );
  }
}

/**
 * Validates request parameters against the selected source configuration.
 * @param {{
 *   source: string,
 *   sourceConfig: { type: 'github'|'gitlab'|'raw'|'git', url: string },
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
 * Resolves an optional private API token strictly from environment variables.
 * Never reads tokens from CLI args or config files, and scopes provider defaults
 * to prevent cross-provider token leakage.
 * @param {{
 *   sourceType: 'github'|'gitlab'|'raw'|'git',
 *   tokenEnv?: string,
 *   env?: NodeJS.ProcessEnv,
 * }} input
 * @returns {string | undefined}
 */
export function resolveTokenFromEnv({ sourceType, tokenEnv, env = process.env }) {
  if (tokenEnv !== undefined) {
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

  /** @type {string[]} */
  const candidates = ['ARTIFACT_TOKEN'];
  if (sourceType === 'github') {
    candidates.push('GITHUB_TOKEN', 'GH_TOKEN');
  } else if (sourceType === 'gitlab') {
    candidates.push('GITLAB_TOKEN', 'GL_TOKEN');
  }

  for (const name of candidates) {
    const val = env[name];
    if (typeof val === 'string' && val.trim().length > 0) {
      return val.trim();
    }
  }

  return undefined;
}

/**
 * Redacts a secret token from text before writing diagnostics.
 * @param {string} text
 * @param {string | undefined} secret
 * @returns {string}
 */
export function redactSecret(text, secret) {
  if (!secret || secret.length < 4) {
    return text;
  }
  return text.split(secret).join('[REDACTED]');
}
