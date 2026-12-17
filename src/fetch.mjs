// Secure artifact fetcher: allowlisted sources, pinned refs, checksums, isolated staging, manifest.
import { randomUUID } from 'node:crypto';
import { chmod, copyFile, lstat, mkdir, open, realpath, rename, rm } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';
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

function checkSecrets(entry, token) {
  if (!token) return;
  const variants = [token, encodeURIComponent(token), Buffer.from(token).toString('base64')];
  const fields = [JSON.stringify(entry), ...Object.values(entry).filter((v) => typeof v === 'string')];
  if (fields.some((field) => variants.some((secret) => field.includes(secret)))) {
    fail('INVALID_REQUEST', 'refusing to record credentials in artifact metadata');
  }
}

async function appendManifest(root, entry, signal) {
  const file = join(root, 'manifest.jsonl');
  const lock = file + '.lock';
  // Serialize cooperating processes. Never truncate a shared file to undo a failed append.
  for (;;) {
    signal.throwIfAborted();
    try {
      await mkdir(lock, { mode: 0o700 });
      break;
    } catch (err) {
      if (err.code !== 'EEXIST') throw err;
      await delay(20, undefined, { signal });
    }
  }
  const pending = join(lock, 'manifest.jsonl');
  try {
    const st = await lstat(file).catch((err) => {
      if (err.code !== 'ENOENT') throw err;
    });
    if (st && !st.isFile()) fail('INVALID_WORKSPACE', 'manifest.jsonl must be a regular file');
    if (st) {
      await copyFile(file, pending, constants.COPYFILE_EXCL);
      // copyFile carries the source mode (e.g. 0644, or read-only on Windows, where chmod only toggles the
      // read-only attribute): restrict it before anything is appended or the copy is published.
      await chmod(pending, 0o600);
    }
    const fh = await open(pending, 'a', 0o600);
    try {
      // open() applies its mode only on creation and subject to umask: pin 0600 on the handle as well.
      await fh.chmod(0o600);
      const line = Buffer.from(JSON.stringify(entry) + '\n');
      for (let offset = 0; offset < line.length;) {
        const { bytesWritten } = await fh.write(line, offset, line.length - offset);
        if (!bytesWritten) fail('MANIFEST_WRITE_FAILED', 'manifest write made no progress');
        offset += bytesWritten;
      }
      await fh.sync();
    } finally {
      await fh.close();
    }
    signal.throwIfAborted();
    // Windows refuses to replace a read-only file by rename: clear the attribute only when it is set, and
    // put it back (still under the lock) if the replacement fails, so a failed update leaves no trace.
    const clearedReadOnly = Boolean(st) && process.platform === 'win32' && !(st.mode & 0o200);
    if (clearedReadOnly) await chmod(file, 0o600);
    try {
      await rename(pending, file);
    } catch (err) {
      if (clearedReadOnly) {
        try {
          await chmod(file, st.mode & 0o777);
        } catch (restoreErr) {
          err.restoreError = restoreErr;
          err.message += `; additionally failed to restore the read-only attribute of manifest.jsonl: ${restoreErr.message}`;
        }
      }
      throw err;
    }
  } finally {
    // A cleanup error after publication must never cause removal of the recorded artifact.
    await rm(lock, { recursive: true, force: true, maxRetries: 3 }).catch(() => {});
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
  checkSecrets({ source: p.src.alias, path: p.path, asset: p.asset, ref: p.ref?.value, localName: p.localName }, p.tok);
  const { root, staging } = await prepareWorkspace(params.workspace);
  const now = options.now ?? (() => new Date());
  const id = stagingId(now());
  const dir = join(staging, id);
  const workDir = join(dir, '.work');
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

  await mkdir(dir);
  try {
    await mkdir(workDir);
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

    const entry = {
      schema: MANIFEST_SCHEMA,
      id,
      fetchedAt: now().toISOString(),
      source: p.src.alias,
      type: p.src.type,
      url: redactUrl(result.url).split(/[?#]/, 1)[0],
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
    checkSecrets(entry, p.tok);
    await rename(tmpFile, finalPath);
    await chmod(finalPath, 0o444);
    await rm(workDir, { recursive: true, force: true });
    await appendManifest(root, entry, signal);
    return entry;
  } catch (err) {
    await rm(dir, { recursive: true, force: true, maxRetries: 3 }).catch(() => {});
    if (err instanceof ArtifactFetchError) throw err;
    if (signal.aborted) throw new ArtifactFetchError('TIMEOUT', 'operation timed out', { cause: err });
    throw err;
  }
}
