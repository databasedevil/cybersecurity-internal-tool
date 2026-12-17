// Hardened HTTP: https only, redirect allowlist, origin-scoped credentials, bounded bodies.
import { open } from 'node:fs/promises';
import { ArtifactFetchError, ContentHasher, fail, redactUrl } from './util.mjs';

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
export const USER_AGENT = 'artifact-fetch/1 (node)';

/**
 * Policy for one fetch operation.
 * @typedef {{ allowedHosts: Set<string>, credentialOrigin: string|null, token: string|null,
 *   maxRedirects: number, signal: AbortSignal, fetchImpl: typeof fetch }} HttpContext
 */

function assertAllowed(u, ctx) {
  if (u.protocol !== 'https:') fail('INSECURE_REDIRECT', `refusing non-https URL ${redactUrl(u)}`);
  if (u.username || u.password) fail('INSECURE_REDIRECT', 'refusing URL with embedded credentials');
  if (!ctx.allowedHosts.has(u.host.toLowerCase()) && !ctx.allowedHosts.has(u.hostname.toLowerCase())) {
    fail('HOST_NOT_ALLOWED', `host ${u.host} is not allowed for this source`);
  }
}

async function discard(res) {
  try {
    await res.body?.cancel();
  } catch {
    /* ignore */
  }
}

/**
 * Perform a request, following only allowlisted https redirects. The bearer token is attached only
 * when the current URL's origin equals ctx.credentialOrigin, so it never follows a cross-origin redirect.
 * Returns a 2xx Response; any other status throws.
 */
export async function request(url, ctx, { method = 'GET', headers = {} } = {}) {
  let current = new URL(url);
  for (let hop = 0; ; hop++) {
    assertAllowed(current, ctx);
    const h = new Headers(headers);
    h.set('user-agent', USER_AGENT);
    if (ctx.token && ctx.credentialOrigin && current.origin === ctx.credentialOrigin) {
      h.set('authorization', `Bearer ${ctx.token}`);
    } else {
      h.delete('authorization');
    }
    let res;
    try {
      res = await ctx.fetchImpl(current.href, { method, headers: h, redirect: 'manual', signal: ctx.signal });
    } catch (err) {
      if (err instanceof ArtifactFetchError) throw err;
      if (ctx.signal.aborted) fail('TIMEOUT', `request timed out or was aborted: ${redactUrl(current)}`);
      fail('NETWORK_ERROR', `request failed: ${redactUrl(current)}`);
    }
    if (REDIRECT_STATUSES.has(res.status)) {
      await discard(res);
      if (hop >= ctx.maxRedirects) fail('TOO_MANY_REDIRECTS', `too many redirects from ${redactUrl(url)}`);
      const loc = res.headers.get('location');
      if (!loc) fail('BAD_REDIRECT', `redirect without location from ${redactUrl(current)}`);
      let next;
      try {
        next = new URL(loc, current);
      } catch {
        fail('BAD_REDIRECT', `invalid redirect location from ${redactUrl(current)}`);
      }
      if (current.protocol === 'https:' && next.protocol !== 'https:') {
        fail('INSECURE_REDIRECT', `refusing redirect to non-https URL from ${redactUrl(current)}`);
      }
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
 * Aborts and throws once more than maxBytes have been received.
 */
export async function streamToFile(source, filePath, { maxBytes, expectedSize = null, url }) {
  const fh = await open(filePath, 'wx', 0o600);
  const hasher = new ContentHasher(expectedSize);
  try {
    for await (const chunk of source) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      if (hasher.size + buf.length > maxBytes) {
        fail('TOO_LARGE', `download from ${url ? redactUrl(url) : 'source'} exceeds ${maxBytes} bytes`);
      }
      hasher.update(buf);
      let off = 0;
      while (off < buf.length) {
        const { bytesWritten } = await fh.write(buf, off, buf.length - off);
        off += bytesWritten;
      }
    }
    await fh.sync();
  } finally {
    await fh.close();
  }
  return hasher.digest();
}

export async function downloadToFile(url, ctx, filePath, { headers = {}, maxBytes, expectedSize = null }) {
  const { res, finalUrl } = await request(url, ctx, { headers });
  checkDeclaredLength(res, maxBytes, finalUrl);
  if (!res.body) return streamToFile([], filePath, { maxBytes, expectedSize, url });
  try {
    return await streamToFile(res.body, filePath, { maxBytes, expectedSize, url: finalUrl });
  } catch (err) {
    await discard(res);
    throw err;
  }
}
