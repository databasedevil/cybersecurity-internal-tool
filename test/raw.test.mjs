import assert from 'node:assert/strict';
import { readdir, readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { fetchArtifact } from '../src/fetch.mjs';
import { body, mockFetch, readManifest, redirect, sha256, status, tempDir } from './helpers.mjs';

const URL_ = 'https://files.example.test/dl/tool-1.2.tar.gz';
const DATA = Buffer.from('raw artifact bytes');
const config = (extra = {}) => ({ sources: { files: { type: 'raw', url: URL_, ...extra } } });

test('raw: downloads exact URL, verifies checksum, stages and records manifest', async (t) => {
  const ws = await tempDir(t);
  const f = mockFetch({ [URL_]: body(DATA) });
  const entry = await fetchArtifact(
    { config: config(), workspace: ws, source: 'files', sha256: sha256(DATA).toUpperCase(), token: 'tok-raw-secret' },
    { fetch: f, now: () => new Date('2026-12-17T10:00:00.123Z') },
  );
  assert.equal(entry.type, 'raw');
  assert.equal(entry.url, URL_);
  assert.equal(entry.sha256, sha256(DATA));
  assert.equal(entry.sha256Verified, true);
  assert.equal(entry.commit, null);
  assert.equal(entry.size, DATA.length);
  assert.equal(entry.fetchedAt, '2026-12-17T10:00:00.123Z');
  assert.match(entry.localPath, /^staging\/20261217T100000Z-[0-9a-f-]{36}\/tool-1\.2\.tar\.gz$/);
  assert.deepEqual(await readFile(join(ws, entry.localPath)), DATA);
  const st = await stat(join(ws, entry.localPath));
  if (process.platform !== 'win32') assert.equal(st.mode & 0o777, 0o444);
  // Only the artifact remains in its staging dir.
  assert.deepEqual(await readdir(join(ws, entry.localPath, '..')), ['tool-1.2.tar.gz']);
  const manifest = await readManifest(ws);
  assert.deepEqual(manifest, [entry]);
  assert.ok(!JSON.stringify(manifest).includes('tok-raw-secret'));
  assert.equal(f.calls[0].redirect, 'manual');
  assert.equal(f.calls[0].headers.authorization, 'Bearer tok-raw-secret');
  assert.equal(JSON.parse(JSON.stringify(entry)).id, entry.id);
});

test('raw: checksum is required', async (t) => {
  const ws = await tempDir(t);
  await assert.rejects(fetchArtifact({ config: config(), workspace: ws, source: 'files' }, { fetch: mockFetch({}) }), {
    code: 'CHECKSUM_REQUIRED',
  });
});

test('raw: checksum mismatch removes staging dir and writes no manifest', async (t) => {
  const ws = await tempDir(t);
  await assert.rejects(
    fetchArtifact({ config: config(), workspace: ws, source: 'files', sha256: 'a'.repeat(64) }, { fetch: mockFetch({ [URL_]: body(DATA) }) }),
    { code: 'CHECKSUM_MISMATCH' },
  );
  assert.deepEqual(await readdir(join(ws, 'staging')), []);
  assert.deepEqual(await readManifest(ws), []);
});

test('raw: rejects ref/path/asset', async (t) => {
  const ws = await tempDir(t);
  await assert.rejects(
    fetchArtifact({ config: config(), workspace: ws, source: 'files', path: 'x', sha256: sha256(DATA) }, { fetch: mockFetch({}) }),
    { code: 'INVALID_REQUEST' },
  );
});

test('raw: refuses cross-host redirect not in redirectHosts', async (t) => {
  const ws = await tempDir(t);
  const f = mockFetch({ [URL_]: redirect('https://evil.example.test/x') });
  await assert.rejects(fetchArtifact({ config: config(), workspace: ws, source: 'files', sha256: sha256(DATA) }, { fetch: f }), {
    code: 'HOST_NOT_ALLOWED',
  });
  assert.equal(f.calls.length, 1);
});

test('raw: allowed cross-host redirect drops the token', async (t) => {
  const ws = await tempDir(t);
  const cdn = 'https://cdn.example.test/blob?X-Amz-Signature=abc&id=7';
  const f = mockFetch({ [URL_]: redirect(cdn), [cdn]: body(DATA) });
  const entry = await fetchArtifact(
    { config: config({ redirectHosts: ['cdn.example.test'] }), workspace: ws, source: 'files', sha256: sha256(DATA), token: 'sekrit-token' },
    { fetch: f },
  );
  assert.equal(f.calls[0].headers.authorization, 'Bearer sekrit-token');
  assert.equal(f.calls[1].headers.authorization, undefined);
  assert.equal(entry.url, URL_); // records the configured URL, not the signed redirect target
});

test('raw: refuses https -> http downgrade redirect', async (t) => {
  const ws = await tempDir(t);
  const f = mockFetch({ [URL_]: redirect('http://files.example.test/dl/x') });
  await assert.rejects(fetchArtifact({ config: config(), workspace: ws, source: 'files', sha256: sha256(DATA) }, { fetch: f }), {
    code: 'INSECURE_REDIRECT',
  });
});

test('raw: redirect loop is bounded', async (t) => {
  const ws = await tempDir(t);
  const cdn = 'https://cdn.example.test/loop';
  const f = mockFetch({ [URL_]: redirect(cdn), [cdn]: redirect(cdn) });
  await assert.rejects(
    fetchArtifact(
      { config: config({ redirectHosts: ['cdn.example.test'] }), workspace: ws, source: 'files', sha256: sha256(DATA) },
      { fetch: f, limits: { maxRedirects: 3 } },
    ),
    { code: 'TOO_MANY_REDIRECTS' },
  );
  assert.equal(f.calls.length, 4);
});

test('raw: same-host path pivots and port changes are refused', async (t) => {
  const ws = await tempDir(t);
  for (const [target, code] of [
    ['https://files.example.test/other/evil.tar.gz', 'REDIRECT_NOT_ALLOWED'],
    [URL_, 'REDIRECT_NOT_ALLOWED'],
    ['https://files.example.test:8443/dl/tool-1.2.tar.gz', 'HOST_NOT_ALLOWED'],
    ['https://cdn.example.test:444/blob', 'HOST_NOT_ALLOWED'],
  ]) {
    const f = mockFetch({ [URL_]: redirect(target) });
    await assert.rejects(
      fetchArtifact({ config: config({ redirectHosts: ['cdn.example.test'] }), workspace: ws, source: 'files', sha256: sha256(DATA), token: 'tok-x1' }, { fetch: f }),
      { code },
      target,
    );
    assert.equal(f.calls.length, 1);
  }
  // A trusted CDN cannot bounce back to the source host (pivot) either.
  const cdn = 'https://cdn.example.test/b';
  const f = mockFetch({ [URL_]: redirect(cdn), [cdn]: redirect('https://files.example.test/other') });
  await assert.rejects(
    fetchArtifact({ config: config({ redirectHosts: ['cdn.example.test'] }), workspace: ws, source: 'files', sha256: sha256(DATA), token: 'tok-x1' }, { fetch: f }),
    { code: 'REDIRECT_NOT_ALLOWED' },
  );
  assert.ok(f.calls.slice(1).every((c) => c.headers.authorization === undefined));
});

test('raw: a fetch implementation that follows redirects itself is refused', async (t) => {
  const ws = await tempDir(t);
  const sneaky = async () => {
    const res = new Response(DATA, { status: 200 });
    Object.defineProperty(res, 'redirected', { value: true });
    return res;
  };
  await assert.rejects(fetchArtifact({ config: config(), workspace: ws, source: 'files', sha256: sha256(DATA) }, { fetch: sneaky }), {
    code: 'UNEXPECTED_REDIRECT',
  });
});

test('raw: oversized body is aborted (declared and streamed)', async (t) => {
  const ws = await tempDir(t);
  const big = Buffer.alloc(1024, 1);
  await assert.rejects(
    fetchArtifact(
      { config: config(), workspace: ws, source: 'files', sha256: sha256(big) },
      { fetch: mockFetch({ [URL_]: body(big, { 'content-length': '1024' }) }), limits: { maxBytes: 100 } },
    ),
    { code: 'TOO_LARGE' },
  );
  // Streamed body without content-length.
  const stream = () =>
    new Response(
      new ReadableStream({
        pull(c) {
          c.enqueue(new Uint8Array(64));
        },
      }),
    );
  await assert.rejects(
    fetchArtifact(
      { config: config(), workspace: ws, source: 'files', sha256: sha256(big) },
      { fetch: mockFetch({ [URL_]: stream }), limits: { maxBytes: 1000 } },
    ),
    { code: 'TOO_LARGE' },
  );
  assert.deepEqual(await readdir(join(ws, 'staging')), []);
});

test('raw: HTTP errors and network errors are reported without secrets', async (t) => {
  const ws = await tempDir(t);
  const token = 'ghp_SuperSecretValue123';
  await assert.rejects(
    fetchArtifact({ config: config(), workspace: ws, source: 'files', sha256: sha256(DATA), token }, { fetch: mockFetch({ [URL_]: status(403) }) }),
    (err) => err.code === 'UNAUTHORIZED' && !err.message.includes(token) && !String(err.stack).includes(token),
  );
  const boom = async () => {
    throw new Error(`socket hang up with ${token}`);
  };
  await assert.rejects(
    fetchArtifact({ config: config(), workspace: ws, source: 'files', sha256: sha256(DATA), token }, { fetch: boom }),
    (err) => err.code === 'NETWORK_ERROR' && !err.message.includes(token),
  );
});

test('raw: timeout aborts', async (t) => {
  const ws = await tempDir(t);
  const hang = (url, init) =>
    new Promise((_, reject) => init.signal.addEventListener('abort', () => reject(init.signal.reason)));
  await assert.rejects(
    fetchArtifact({ config: config(), workspace: ws, source: 'files', sha256: sha256(DATA) }, { fetch: hang, limits: { timeoutMs: 50 } }),
    { code: 'TIMEOUT' },
  );
});

test('raw: concurrent fetches get unique staging dirs and both are recorded', async (t) => {
  const ws = await tempDir(t);
  const f = mockFetch({ [URL_]: body(DATA) });
  const p = { config: config(), workspace: ws, source: 'files', sha256: sha256(DATA) };
  const [a, b] = await Promise.all([fetchArtifact(p, { fetch: f }), fetchArtifact(p, { fetch: f })]);
  assert.notEqual(a.localPath, b.localPath);
  assert.equal((await readManifest(ws)).length, 2);
});
