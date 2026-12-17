// Hardened HTTP: https only, approved endpoints, explicit redirect policy, scoped credentials, bounded bodies.
import { createReadStream } from 'node:fs';
import { open } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { ArtifactFetchError, ContentHasher, fail, redactUrl } from './util.mjs';

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
export const USER_AGENT = 'artifact-fetch/1 (node)';

/**
 * Policy for one fetch operation (shared with fetch.mjs through ctx).
 * - allowedHosts: exact `host` values (hostname plus non-default port) a request may START at.
 * - credentialOrigin: the only origin that may ever receive the bearer token.
 * @typedef {{ allowedHosts: Set<string>, credentialOrigin: string|null, token: string|null,
 *   maxRedirects: number, signal: AbortSignal, fetchImpl: typeof fetch }} HttpContext
 *
 * A redirect policy is `(next: URL, from: URL) => 'endpoint' | 'download' | false`.
 * 'endpoint' = an approved endpoint of the configured source (credentials allowed on credentialOrigin);
 * 'download' = an explicitly trusted download host (never receives credentials);
 * false = refused. Without a policy every redirect is refused.
 */

function assertSafeUrl(u, code) {
  if (u.protocol !== 'https:') fail(code, `refusing non-https URL ${redactUrl(u)}`);
  if (u.username || u.password) fail(code, 'refusing URL with embedded credentials');
}

function assertStart(u, ctx) {
  assertSafeUrl(u, 'INSECURE_URL');
  // Exact host match (port included): a different port is a different endpoint.
  if (!ctx.allowedHosts.has(u.host.toLowerCase())) fail('HOST_NOT_ALLOWED', `host ${u.host} is not allowed for this source`);
}

async function discard(res) {
  try {
    await res.body?.cancel();
  } catch {
    /* ignore */
  }
}

/** Lower-case hostname of a `host` value (strips a `:port`; keeps IPv6 brackets). */
export function hostnameOf(host) {
  const h = String(host).toLowerCase();
  const m = /^(\[[^\]]*\]|[^:]*)(?::\d*)?$/.exec(h);
  return m ? m[1] : h;
}

/**
 * Trusted download hosts minus every entry naming the same hostname as one of `endpoints` (URLs or host
 * values). A bare allowlisted hostname must never re-admit a configured endpoint on another port
 * (e.g. source on :8443, redirect to :443); distinct CDN hostnames are kept.
 */
export function excludeEndpointHostnames(hosts, ...endpoints) {
  const names = new Set(endpoints.map((e) => hostnameOf(e instanceof URL ? e.host : e)));
  return new Set([...hosts].map((h) => h.toLowerCase()).filter((h) => !names.has(hostnameOf(h))));
}

/** Default download policy (used by raw sources): only a different hostname that is explicitly allowlisted. */
export function trustedHostRedirects(start, hosts) {
  const trusted = excludeEndpointHostnames(hosts, start);
  return (next) => (trusted.has(next.host.toLowerCase()) ? 'download' : false);
}

/**
 * Perform a request. The start URL must be on ctx.allowedHosts. Redirects are refused unless
 * `followRedirect` approves the target. The bearer token is sent only to ctx.credentialOrigin, and
 * only for the start URL or a redirect the policy classifies as an approved 'endpoint'.
 * Returns a 2xx Response; any other status throws.
 */
export async function request(url, ctx, { method = 'GET', headers = {}, followRedirect = null } = {}) {
  const start = new URL(url);
  assertStart(start, ctx);
  let current = start;
  let approved = true;
  // hostname -> exact host (port included) used on this request chain. A hop that reuses a hostname on a
  // different port is a different endpoint and is refused whatever the redirect policy says.
  const seen = new Map([[hostnameOf(start.host), start.host.toLowerCase()]]);
  for (let hop = 0; ; hop++) {
    const h = new Headers(headers);
    h.set('user-agent', USER_AGENT);
    h.delete('authorization');
    if (ctx.token && approved && ctx.credentialOrigin && current.origin === ctx.credentialOrigin) {
      h.set('authorization', `Bearer ${ctx.token}`);
    }
    let res;
    try {
      res = await ctx.fetchImpl(current.href, { method, headers: h, redirect: 'manual', signal: ctx.signal });
    } catch (err) {
      if (err instanceof ArtifactFetchError) throw err;
      if (ctx.signal.aborted) fail('TIMEOUT', `request timed out or was aborted: ${redactUrl(current)}`);
      fail('NETWORK_ERROR', `request failed: ${redactUrl(current)}`);
    }
    if (res.redirected) {
      await discard(res);
      fail('UNEXPECTED_REDIRECT', `fetch implementation followed a redirect for ${redactUrl(current)}`);
    }
    if (REDIRECT_STATUSES.has(res.status)) {
      await discard(res);
      if (!followRedirect) fail('UNEXPECTED_REDIRECT', `refusing redirect from ${redactUrl(current)}`);
      if (hop >= ctx.maxRedirects) fail('TOO_MANY_REDIRECTS', `too many redirects from ${redactUrl(url)}`);
      const loc = res.headers.get('location');
      if (!loc) fail('BAD_REDIRECT', `redirect without location from ${redactUrl(current)}`);
      let next;
      try {
        next = new URL(loc, current);
      } catch {
        fail('BAD_REDIRECT', `invalid redirect location from ${redactUrl(current)}`);
      }
      next.hash = '';
      assertSafeUrl(next, 'INSECURE_REDIRECT');
      const nextHost = next.host.toLowerCase();
      const prior = seen.get(hostnameOf(nextHost));
      if (prior !== undefined && prior !== nextHost) {
        fail('HOST_NOT_ALLOWED', `redirect to ${redactUrl(next)} changes the port of an endpoint already used`);
      }
      const cls = followRedirect(next, current);
      if (cls !== 'endpoint' && cls !== 'download') {
        const sameHost = next.host.toLowerCase() === current.host.toLowerCase() || next.host.toLowerCase() === start.host.toLowerCase();
        fail(sameHost ? 'REDIRECT_NOT_ALLOWED' : 'HOST_NOT_ALLOWED', `redirect to ${redactUrl(next)} is not allowed`);
      }
      approved = cls === 'endpoint';
      seen.set(hostnameOf(nextHost), nextHost);
      current = next;
      if (res.status === 303 && method !== 'HEAD') method = 'GET';
      continue;
    }
    if (res.status < 200 || res.status > 299) {
      await discard(res);
      const code =
        res.status === 404 ? 'NOT_FOUND' : res.status === 401 || res.status === 403 ? 'UNAUTHORIZED' : 'HTTP_ERROR';
      fail(code, `HTTP ${res.status} for ${redactUrl(current)}`);
    }
    return { res, finalUrl: current };
  }
}

function checkDeclaredLength(res, max, url) {
  const cl = res.headers.get('content-length');
  if (cl !== null && /^\d+$/.test(cl) && Number(cl) > max) {
    fail('TOO_LARGE', `response from ${redactUrl(url)} exceeds ${max} bytes`);
  }
}

/** Read a response body into memory with a hard byte cap. */
export async function readBounded(res, max, url) {
  checkDeclaredLength(res, max, url);
  const chunks = [];
  let total = 0;
  if (res.body) {
    for await (const chunk of res.body) {
      total += chunk.length;
      if (total > max) {
        await discard(res);
        fail('TOO_LARGE', `response from ${redactUrl(url)} exceeds ${max} bytes`);
      }
      chunks.push(chunk);
    }
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c)), total);
}

/** Metadata requests never follow redirects. */
export async function getJson(url, ctx, { headers = {}, maxBytes }) {
  const { res, finalUrl } = await request(url, ctx, {
    headers: { accept: 'application/json', ...headers },
  });
  const buf = await readBounded(res, maxBytes, finalUrl);
  try {
    return JSON.parse(buf.toString('utf8'));
  } catch {
    fail('BAD_RESPONSE', `invalid JSON from ${redactUrl(url)}`);
  }
}

export async function getText(url, ctx, { headers = {}, maxBytes }) {
  const { res, finalUrl } = await request(url, ctx, { headers });
  return (await readBounded(res, maxBytes, finalUrl)).toString('utf8');
}

/**
 * Stream a response body to a new file (created exclusively, mode 0600) while hashing.
 * Aborts once more than maxBytes (or more than expectedSize, when known) have been received.
 */
export async function streamToFile(source, filePath, { maxBytes, expectedSize = null, url }) {
  const fh = await open(filePath, 'wx', 0o600);
  const hasher = new ContentHasher(expectedSize);
  const where = url ? redactUrl(url) : 'source';
  try {
    for await (const chunk of source) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      if (hasher.size + buf.length > maxBytes) fail('TOO_LARGE', `download from ${where} exceeds ${maxBytes} bytes`);
      if (expectedSize !== null && hasher.size + buf.length > expectedSize) {
        fail('SIZE_MISMATCH', `download from ${where} exceeds the expected ${expectedSize} bytes`);
      }
      hasher.update(buf);
      let off = 0;
      while (off < buf.length) {
        const { bytesWritten } = await fh.write(buf, off, buf.length - off);
        if (!Number.isSafeInteger(bytesWritten) || bytesWritten <= 0) fail('WRITE_FAILED', 'write to the staging file made no progress');
        off += bytesWritten;
      }
    }
    await fh.sync();
  } finally {
    await fh.close();
  }
  return hasher.digest();
}

/**
 * Download to a file. `followRedirect` defaults to "a different host that is on ctx.allowedHosts"
 * (download class, no credentials): same-host redirects (path pivots) and port changes are refused.
 */
export async function downloadToFile(url, ctx, filePath, { headers = {}, maxBytes, expectedSize = null, followRedirect } = {}) {
  const policy = followRedirect === undefined ? trustedHostRedirects(new URL(url), ctx.allowedHosts) : followRedirect;
  const { res, finalUrl } = await request(url, ctx, { headers, followRedirect: policy });
  checkDeclaredLength(res, maxBytes, finalUrl);
  if (expectedSize !== null) {
    const cl = res.headers.get('content-length');
    if (cl !== null && /^\d+$/.test(cl) && Number(cl) !== expectedSize) {
      await discard(res);
      fail('SIZE_MISMATCH', `response from ${redactUrl(finalUrl)} declares ${cl} bytes, expected ${expectedSize}`);
    }
  }
  if (!res.body) return streamToFile([], filePath, { maxBytes, expectedSize, url });
  try {
    return await streamToFile(res.body, filePath, { maxBytes, expectedSize, url: finalUrl });
  } catch (err) {
    await discard(res);
    throw err;
  }
}

/** Git blob SHA-1 of a file already on disk (for when the size was not known before downloading). */
export async function gitBlobSha1OfFile(filePath, size) {
  const h = createHash('sha1');
  h.update(`blob ${size}\0`);
  for await (const chunk of createReadStream(filePath)) h.update(chunk);
  return h.digest('hex');
}

const LFS_POINTER = /^version https:\/\/git-lfs\.github\.com\/spec\/v1\r?\n/;

/** True when the small file at filePath is a Git LFS pointer rather than real content. */
export async function isLfsPointerFile(filePath, size) {
  if (size > 1024) return false;
  const chunks = [];
  for await (const c of createReadStream(filePath)) chunks.push(c);
  return LFS_POINTER.test(Buffer.concat(chunks).toString('utf8'));
}

/** Shared post-download checks for repository files: blob identity (even without known size) and LFS pointers. */
export async function verifyRepoBlob({ digest, blob, tmpFile, sha256, path }) {
  if (blob) {
    const actual = digest.gitBlobSha1 ?? (await gitBlobSha1OfFile(tmpFile, digest.size));
    if (actual !== blob) fail('BLOB_MISMATCH', 'downloaded content does not match the repository blob');
  } else if (!sha256) {
    fail('INTEGRITY_UNAVAILABLE', `no verifiable blob id for ${path}; pin --sha256 to fetch it`);
  }
  if ((await isLfsPointerFile(tmpFile, digest.size)) && digest.sha256 !== sha256) {
    fail('LFS_POINTER', `${path} is a Git LFS pointer, not the file content; LFS objects are not fetched`);
  }
}
