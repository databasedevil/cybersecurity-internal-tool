import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const sha256 = (data) => createHash('sha256').update(data).digest('hex');
export const gitBlobSha1 = (data) => {
  const buf = Buffer.from(data);
  return createHash('sha1').update(`blob ${buf.length}\0`).update(buf).digest('hex');
};

export async function tempDir(t, prefix = 'afetch-') {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  t.after(() => rm(dir, { recursive: true, force: true, maxRetries: 3 }));
  return dir;
}

export async function readManifest(workspace) {
  try {
    const text = await readFile(join(workspace, 'manifest.jsonl'), 'utf8');
    return text.split('\n').filter(Boolean).map((l) => JSON.parse(l));
  } catch (err) {
    if (err.code === 'ENOENT') return [];
    throw err;
  }
}

/**
 * Offline fetch mock. routes: { 'GET https://...': handler | Response-init-ish }.
 * handler(req) => Response. Unknown URLs throw (so tests prove no unexpected network access).
 */
export function mockFetch(routes) {
  const calls = [];
  const impl = async (url, init = {}) => {
    const method = init.method ?? 'GET';
    const headers = new Headers(init.headers);
    calls.push({ method, url, headers: Object.fromEntries(headers), redirect: init.redirect });
    const key = `${method} ${url}`;
    const route = routes[key] ?? (method === 'HEAD' ? undefined : routes[url]);
    if (!route) throw new Error(`unexpected request ${key}`);
    return typeof route === 'function' ? route({ method, url, headers }) : route();
  };
  impl.calls = calls;
  return impl;
}

export const json = (obj, init = {}) => () =>
  new Response(JSON.stringify(obj), { status: 200, headers: { 'content-type': 'application/json' }, ...init });
export const body = (data, headers = {}) => () => new Response(data, { status: 200, headers });
export const redirect = (location, status = 302) => () => new Response(null, { status, headers: { location } });
export const status = (code) => () => new Response('nope', { status: code });
