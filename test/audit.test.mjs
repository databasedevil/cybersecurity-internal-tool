import assert from 'node:assert/strict';
import { open, readdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { runCli } from '../bin/fetch-artifact.mjs';
import { fetchArtifact } from '../src/fetch.mjs';
import { body, gitBlobSha1, json, mockFetch, readManifest, sha256, tempDir } from './helpers.mjs';

const config = { sources: { raw: { type: 'raw', url: 'https://files.test/data' } } };
const raw = (workspace, extra = {}, options = {}) => fetchArtifact(
  { workspace, config, source: 'raw', sha256: sha256('data'), ...extra },
  { fetch: body('data'), ...options },
);

test('initialization failure leaves no artifact directory', async (t) => {
  const ws = await tempDir(t);
  await assert.rejects(raw(ws, {}, { limits: { timeoutMs: Number.MAX_SAFE_INTEGER } }));
  assert.deepEqual(await readdir(join(ws, 'staging')), []);
});

test('real CLI and backend reject unsupported commits offline', async (t) => {
  const cwd = await tempDir(t);
  await writeFile(join(cwd, 'sources.json'), JSON.stringify({
    sources: { gh: { type: 'github', url: 'https://github.com/acme/tools' } },
  }));
  const fetch = mockFetch({});
  t.mock.method(globalThis, 'fetch', fetch);
  let errors = '';
  const code = await runCli(['-c', 'sources.json', '-s', 'gh', '-p', 'a', '-r', 'A'.repeat(64)], {
    cwd, stderr: { write: (s) => { errors += s; } }, stdout: { write: assert.fail },
  });
  assert.ok(code > 0);
  assert.match(errors, /ref|SHA|commit/i);
  assert.equal(fetch.calls.length, 0);
});

test('provenance omits query and rejects tokens in metadata before publishing', async (t) => {
  const workspace = await tempDir(t);
  const ref = '1'.repeat(40);
  const path = 'private-secret/file';
  const blobUrl = `https://github.com/acme/tools/blob/${ref}/${path}`;
  const url = 'https://api.github.com/repos/acme/tools/contents/' + path;
  const fetch = mockFetch({
    ['https://api.github.com/repos/acme/tools/commits/' + ref]: body(ref),
    [url + '?ref=' + ref]: ({ headers }) => headers.get('accept') === 'application/vnd.github.raw'
      ? body('data')() : json({
        type: 'file', path, size: 4, sha: gitBlobSha1('data'),
        html_url: `${blobUrl}?tracking=omit-me`,
      })(),
  });
  const params = { workspace, config: { sources: { gh: { type: 'github', url: 'https://github.com/acme/tools' } } }, source: 'gh', path, ref };
  await assert.rejects(fetchArtifact({ ...params, token: 'private-secret' }, { fetch }), { code: 'INVALID_REQUEST' });
  assert.equal(fetch.calls.length, 0);
  await assert.rejects(raw(workspace, { token: sha256('data').slice(0, 15) }), { code: 'INVALID_REQUEST' });
  assert.deepEqual(await readManifest(workspace), []);
  assert.deepEqual(await readdir(join(workspace, 'staging')), []);
  const entry = await fetchArtifact(params, { fetch });
  assert.equal(entry.url, blobUrl);
  assert.deepEqual(await readManifest(workspace), [entry]);
});

test('short writes complete and failed writes or sync cannot damage concurrent records', async (t) => {
  const ws = await tempDir(t);
  const first = await raw(ws);
  const handle = await open(join(ws, 'manifest.jsonl'));
  const proto = Object.getPrototypeOf(handle);
  await handle.close();
  const { write, sync } = proto;
  const manifests = new Set();
  let failSync = true;
  t.mock.method(proto, 'write', async function (buf, offset, length) {
    if (offset === 0 && buf.toString().startsWith('{"schema":')) manifests.add(this);
    if (!manifests.has(this)) return write.apply(this, arguments);
    if (manifests.size === 1 && offset) throw new Error('partial failure');
    if (manifests.size === 2) return { bytesWritten: 0 };
    return write.call(this, buf, offset, Math.min(length, 31));
  });
  t.mock.method(proto, 'sync', async function () {
    if (manifests.has(this) && failSync) {
      failSync = false;
      throw new Error('sync failure');
    }
    return sync.call(this);
  });
  const results = await Promise.allSettled(Array.from({ length: 6 }, () => raw(ws)));
  const successful = results.filter((r) => r.status === 'fulfilled').map((r) => r.value);
  assert.equal(successful.length, 3);
  const entries = await readManifest(ws);
  assert.deepEqual(new Set(entries), new Set([first, ...successful]));
  assert.deepEqual((await readdir(join(ws, 'staging'))).sort(), entries.map((e) => e.id).sort());
  for (const entry of entries) assert.equal(await readFile(join(ws, entry.localPath), 'utf8'), 'data');
});
