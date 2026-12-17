// Secure artifact fetcher: allowlisted sources, pinned refs, checksums, isolated staging, manifest.
import { randomUUID } from 'node:crypto';
import { chmod, lstat, mkdir, open, realpath, rename, rm } from 'node:fs/promises';
import { constants } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';
import { downloadToFile } from './http.mjs';
import { gitFile } from './providers/git.mjs';
import { githubAsset, githubFile } from './providers/github.mjs';
import { gitlabAsset, gitlabFile } from './providers/gitlab.mjs';
import { ArtifactFetchError, fail, redactUrl, sanitizeError } from './util.mjs';
import {
  parseAssetName,
  parseRef,
  parseRepoPath,
  parseSha256,
  parseToken,
  resolveSource,
  safeLocalName,
} from './validate.mjs';

export { ArtifactFetchError } from './util.mjs';

export const MANIFEST_SCHEMA = 1;

export const DEFAULT_LIMITS = Object.freeze({
  maxBytes: 256 * 1024 * 1024, // per artifact
  maxJsonBytes: 4 * 1024 * 1024, // per API metadata response
  maxRepoBytes: 1024 * 1024 * 1024, // git transport: bare repo size cap
  maxRedirects: 5,
  timeoutMs: 5 * 60 * 1000, // whole operation
});

function resolveLimits(overrides) {
  const limits = { ...DEFAULT_LIMITS };
  for (const [k, v] of Object.entries(overrides ?? {})) {
    if (!Object.hasOwn(DEFAULT_LIMITS, k)) fail('INVALID_OPTIONS', `unknown limit ${k}`);
    if (!Number.isSafeInteger(v) || v < 0) fail('INVALID_OPTIONS', `limit ${k} must be a non-negative integer`);
    limits[k] = v;
  }
  return limits;
}

/** Validate the request and decide what to fetch, before touching disk or network. */
function plan({ config, source, ref, path, asset, sha256, token }) {
  const src = resolveSource(config, source);
  const tok = parseToken(token);
  const has = (v) => v !== undefined && v !== null && v !== '';
  if (src.type === 'raw') {
    if (has(ref) || has(path) || has(asset)) fail('INVALID_REQUEST', 'raw sources take no ref, path or asset');
    const last = src.url.pathname.split('/').pop() || '';
    let name;
    try {
      name = decodeURIComponent(last);
    } catch {
      name = last;
    }
    return { src, tok, mode: 'raw', sha256: parseSha256(sha256, { required: true, what: 'raw URLs' }), localName: safeLocalName(name) };
  }
  const r = parseRef(ref);
  if (src.type === 'git') {
    if (has(asset)) fail('INVALID_REQUEST', 'git sources do not support release assets');
    const p = parseRepoPath(path);
    return { src, tok, mode: 'file', ref: r, path: p, sha256: parseSha256(sha256, { required: false }), localName: safeLocalName(p.split('/').pop()) };
  }
  if (has(path) === has(asset)) fail('INVALID_REQUEST', 'exactly one of path or asset is required');
  if (has(asset)) {
    const a = parseAssetName(asset);
    if (r.kind !== 'tag') fail('INVALID_REF', 'release assets require a tag ref');
    return { src, tok, mode: 'asset', ref: r, asset: a, sha256: parseSha256(sha256, { required: true, what: 'release assets' }), localName: safeLocalName(a) };
  }
  const p = parseRepoPath(path);
  return { src, tok, mode: 'file', ref: r, path: p, sha256: parseSha256(sha256, { required: false }), localName: safeLocalName(p.split('/').pop()) };
}

async function prepareWorkspace(workspace) {
  if (typeof workspace !== 'string' || workspace.length === 0) fail('INVALID_WORKSPACE', 'workspace must be a directory path');
  const abs = resolve(workspace);
  await mkdir(abs, { recursive: true });
  const root = await realpath(abs);
  if (!(await lstat(root)).isDirectory()) fail('INVALID_WORKSPACE', 'workspace is not a directory');
  const staging = join(root, 'staging');
  await mkdir(staging, { recursive: true });
  const st = await lstat(staging);
  if (st.isSymbolicLink() || !st.isDirectory()) fail('INVALID_WORKSPACE', 'workspace/staging must be a real directory');
  return { root, staging };
}

function stagingId(now) {
  const ts = now.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
  return `${ts}-${randomUUID()}`;
}

async function appendManifest(root, entry) {
  const file = join(root, 'manifest.jsonl');
  try {
    const st = await lstat(file);
    if (!st.isFile()) fail('INVALID_WORKSPACE', 'manifest.jsonl must be a regular file');
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }
  const flags = constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | (constants.O_NOFOLLOW ?? 0);
  const fh = await open(file, flags, 0o600);
  try {
    // One write call per line so concurrent appenders do not interleave partial lines.
    await fh.write(`${JSON.stringify(entry)}\n`);
    await fh.sync();
  } finally {
    await fh.close();
  }
}

/**
 * Fetch one artifact from an allowlisted source into an isolated staging directory and record it.
 *
 * @param {{config: object, workspace: string, source: string, ref?: string, path?: string,
 *          asset?: string, sha256?: string, token?: string}} params
 * @param {{fetch?: typeof fetch, runGit?: Function, limits?: object, now?: () => Date}} [options]
 *        Injection points for tests and callers; all optional.
 * @returns {Promise<object>} the manifest entry (JSON-safe; never contains the token)
 */
export async function fetchArtifact(params, options = {}) {
  const secrets = typeof params?.token === 'string' ? [params.token] : [];
  try {
    return await fetchArtifactInner(params ?? {}, options);
  } catch (err) {
    throw sanitizeError(err, secrets);
  }
}

async function fetchArtifactInner(params, options) {
  const limits = resolveLimits(options.limits);
  const p = plan(params);
  const { root, staging } = await prepareWorkspace(params.workspace);
  const now = options.now ?? (() => new Date());
  const id = stagingId(now());
  const dir = join(staging, id);
  await mkdir(dir); // non-recursive: fails if it somehow exists
  const workDir = join(dir, '.work');
  await mkdir(workDir);
  const tmpFile = join(workDir, 'download.partial');

  const signal = AbortSignal.timeout(limits.timeoutMs);
  const ctx = {
    fetchImpl: options.fetch ?? globalThis.fetch,
    token: p.tok,
    signal,
    maxRedirects: limits.maxRedirects,
    allowedHosts: new Set(),
    credentialOrigin: null,
  };
  const args = { source: p.src, ref: p.ref, path: p.path, asset: p.asset, sha256: p.sha256, token: p.tok, ctx, limits, tmpFile, workDir };

  try {
    let result;
    if (p.mode === 'raw') {
      ctx.allowedHosts = new Set([p.src.url.host.toLowerCase(), ...p.src.redirectHosts]);
      ctx.credentialOrigin = p.src.url.origin;
      const digest = await downloadToFile(p.src.url.href, ctx, tmpFile, { maxBytes: limits.maxBytes });
      result = { commit: null, url: p.src.url.href, blob: null, digest };
    } else if (p.src.type === 'github') {
      result = p.mode === 'asset' ? await githubAsset(args) : await githubFile(args);
    } else if (p.src.type === 'gitlab') {
      result = p.mode === 'asset' ? await gitlabAsset(args) : await gitlabFile(args);
    } else if (p.src.type === 'git') {
      result = await gitFile({ ...args, runGit: options.runGit });
    } else {
      fail('INVALID_CONFIG', 'unsupported source type');
    }

    const { digest } = result;
    if (p.sha256 && digest.sha256 !== p.sha256) {
      fail('CHECKSUM_MISMATCH', `sha256 mismatch: expected ${p.sha256}, got ${digest.sha256}`);
    }

    const finalPath = join(dir, p.localName);
    if (!finalPath.startsWith(dir + sep)) fail('INVALID_PATH', 'local path escaped staging directory');
    await rename(tmpFile, finalPath);
    await chmod(finalPath, 0o444); // read-only, never executable
    await rm(workDir, { recursive: true, force: true });

    const entry = {
      schema: MANIFEST_SCHEMA,
      id,
      fetchedAt: now().toISOString(),
      source: p.src.alias,
      type: p.src.type,
      url: redactUrl(result.url),
      ref: p.ref?.value ?? null,
      commit: result.commit ?? null,
      path: p.path ?? null,
      asset: p.asset ?? null,
      sha256: digest.sha256,
      sha256Verified: Boolean(p.sha256),
      gitBlob: result.blob ?? null,
      size: digest.size,
      localPath: relative(root, finalPath).split(sep).join('/'),
    };
    await appendManifest(root, entry);
    return entry;
  } catch (err) {
    await rm(dir, { recursive: true, force: true, maxRetries: 3 }).catch(() => {});
    if (err instanceof ArtifactFetchError) throw err;
    if (signal.aborted) throw new ArtifactFetchError('TIMEOUT', 'operation timed out', { cause: err });
    throw err;
  }
}
