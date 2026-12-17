// Focused offline regressions: port pinning across hosts/hops, short-secret redaction, zero-progress
// writes, manifest permissions and case-insensitive symbolic ref rejection.
import assert from 'node:assert/strict';
import fsp, { chmod, open, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { join, sep } from 'node:path';
import { test } from 'node:test';
import { fetchArtifact } from '../src/fetch.mjs';
import { request, streamToFile } from '../src/http.mjs';
import { redactSecrets, sanitizeError } from '../src/util.mjs';
import { parseRef } from '../src/validate.mjs';
import { body, json, mockFetch, readManifest, redirect, sha256, tempDir } from './helpers.mjs';

const DATA = Buffer.from('port pinned bytes');
const noToken = (data) => ({ headers }) => {
  assert.equal(headers.get('authorization'), null, 'download hosts never receive the token');
  return body(data)();
};

// ---------------------------------------------------------------- raw

test('raw: bare allowlisted hostname never re-admits the source hostname on another port', async (t) => {
  const ws = await tempDir(t);
  const src = 'https://files.example.test:8443/dl/tool.bin';
  const cfg = { sources: { f: { type: 'raw', url: src, redirectHosts: ['files.example.test', 'cdn.example.test'] } } };
  const P = { config: cfg, workspace: ws, source: 'f', sha256: sha256(DATA), token: 'tok-raw' };

  // 8443 -> 443 on the same hostname.
  let f = mockFetch({ [src]: redirect('https://files.example.test/dl/tool.bin') });
  await assert.rejects(fetchArtifact(P, { fetch: f }), { code: 'HOST_NOT_ALLOWED' });
  assert.equal(f.calls.length, 1);

  // Via a trusted CDN hop back to the source hostname on 443.
  f = mockFetch({
    [src]: redirect('https://cdn.example.test/a'),
    'https://cdn.example.test/a': redirect('https://files.example.test/dl/tool.bin'),
  });
  await assert.rejects(fetchArtifact(P, { fetch: f }), { code: 'HOST_NOT_ALLOWED' });
  assert.equal(f.calls.length, 2);

  // A distinct trusted CDN still works (without the token).
  f = mockFetch({ [src]: redirect('https://cdn.example.test/a'), 'https://cdn.example.test/a': noToken(DATA) });
  const entry = await fetchArtifact(P, { fetch: f });
  assert.equal(entry.sha256, sha256(DATA));
  assert.equal((await readManifest(ws)).length, 1);
});

test('request: a hop reusing an earlier hostname on another port is refused whatever the policy says', async () => {
  const ctx = {
    allowedHosts: new Set(['a.example.test:8443']),
    credentialOrigin: null,
    token: null,
    maxRedirects: 5,
    signal: new AbortController().signal,
  };
  for (const back of ['https://a.example.test/x', 'https://A.EXAMPLE.TEST:9443/x']) {
    ctx.fetchImpl = mockFetch({
      'https://a.example.test:8443/start': redirect('https://b.example.test/hop'),
      'https://b.example.test/hop': redirect(back),
    });
    await assert.rejects(request('https://a.example.test:8443/start', ctx, { followRedirect: () => 'download' }), {
      code: 'HOST_NOT_ALLOWED',
    });
    assert.equal(ctx.fetchImpl.calls.length, 2, back);
  }
  // b -> b:444 after b on 443 is a port change too.
  ctx.fetchImpl = mockFetch({
    'https://a.example.test:8443/start': redirect('https://b.example.test/hop'),
    'https://b.example.test/hop': redirect('https://b.example.test:444/x'),
  });
  await assert.rejects(request('https://a.example.test:8443/start', ctx, { followRedirect: () => 'download' }), {
    code: 'HOST_NOT_ALLOWED',
  });
});

// ---------------------------------------------------------------- GitHub Enterprise

test('github enterprise: bare allowlisted hostname does not admit the API host on 443; distinct CDN kept', async (t) => {
  const ws = await tempDir(t);
  const COMMIT = '3'.repeat(40);
  const base = 'https://ghe.corp.test:8443/api/v3/repos/acme/tools';
  const ASSET_API = `${base}/releases/assets/7`;
  const cfg = {
    sources: { e: { type: 'github', url: 'https://ghe.corp.test:8443/acme/tools', redirectHosts: ['ghe.corp.test', 'cdn.corp.test'] } },
  };
  const routes = (target, extra = {}) => ({
    [`${base}/releases/tags/v2`]: json({ tag_name: 'v2', assets: [{ id: 7, name: 'x.bin', url: ASSET_API, size: DATA.length }] }),
    [`${base}/git/ref/tags/v2`]: json({ ref: 'refs/tags/v2', object: { type: 'commit', sha: COMMIT } }),
    [ASSET_API]: redirect(target),
    ...extra,
  });
  const P = { config: cfg, workspace: ws, source: 'e', ref: 'v2', asset: 'x.bin', sha256: sha256(DATA), token: 'ghe-tok' };

  let f = mockFetch(routes('https://ghe.corp.test/api/v3/repos/acme/tools/releases/assets/7'));
  await assert.rejects(fetchArtifact(P, { fetch: f }), { code: 'HOST_NOT_ALLOWED' });
  assert.ok(!f.calls.some((c) => c.url.startsWith('https://ghe.corp.test/')));

  f = mockFetch(routes('https://cdn.corp.test/a', { 'https://cdn.corp.test/a': redirect('https://ghe.corp.test/steal') }));
  await assert.rejects(fetchArtifact(P, { fetch: f }), { code: 'HOST_NOT_ALLOWED' });
  assert.ok(!f.calls.some((c) => c.url.startsWith('https://ghe.corp.test/')));

  f = mockFetch(routes('https://cdn.corp.test/a', { 'https://cdn.corp.test/a': noToken(DATA) }));
  const entry = await fetchArtifact(P, { fetch: f });
  assert.equal(entry.commit, COMMIT);
  assert.equal(entry.url, 'https://ghe.corp.test:8443/acme/tools/releases/download/v2/x.bin');
});

// ---------------------------------------------------------------- GitLab

test('gitlab: bare allowlisted hostname does not admit the source host on 443 (direct links and hops)', async (t) => {
  const ws = await tempDir(t);
  const COMMIT = 'b'.repeat(40);
  const ORIGIN = 'https://gitlab.corp.test:8443';
  const PROJ = `${ORIGIN}/api/v4/projects/${encodeURIComponent('sec/scanner')}`;
  const DIRECT = `${ORIGIN}/sec/scanner/-/releases/v3/downloads/scanner`;
  const PORT443 = 'https://gitlab.corp.test/sec/scanner/uploads/' + 'a'.repeat(32) + '/scanner';
  const EXT = 'https://dl.example.test/scanner';
  const cfg = {
    sources: { g: { type: 'gitlab', url: `${ORIGIN}/sec/scanner`, redirectHosts: ['gitlab.corp.test', 'dl.example.test'] } },
  };
  const routes = (link, extra = {}) => ({
    [`${PROJ}/releases/v3`]: json({ tag_name: 'v3', commit: { id: COMMIT }, assets: { links: [{ name: 'scanner', ...link }] } }),
    [`${PROJ}/repository/tags/v3`]: json({ name: 'v3', commit: { id: COMMIT } }),
    ...extra,
  });
  const P = { config: cfg, workspace: ws, source: 'g', ref: 'v3', asset: 'scanner', sha256: sha256(DATA), token: 'glpat-1' };
  const reaches443 = (f) => f.calls.some((c) => c.url.startsWith('https://gitlab.corp.test/'));

  // Direct link (either field) naming the source hostname on 443.
  for (const link of [{ url: PORT443 }, { direct_asset_url: PORT443, url: PORT443 }]) {
    const f = mockFetch(routes(link));
    await assert.rejects(fetchArtifact(P, { fetch: f }), { code: 'HOST_NOT_ALLOWED' });
    assert.equal(f.calls.length, 1);
  }
  // Approved permalink redirecting to 443.
  let f = mockFetch(routes({ url: DIRECT }, { [DIRECT]: redirect(PORT443) }));
  await assert.rejects(fetchArtifact(P, { fetch: f }), { code: 'HOST_NOT_ALLOWED' });
  assert.ok(!reaches443(f));
  // Trusted external host redirecting to 443.
  f = mockFetch(routes({ url: EXT }, { [EXT]: redirect(PORT443) }));
  await assert.rejects(fetchArtifact(P, { fetch: f }), { code: 'HOST_NOT_ALLOWED' });
  assert.ok(!reaches443(f));
  // Distinct trusted host still works, direct and via the permalink, never with the token.
  f = mockFetch(routes({ url: EXT }, { [EXT]: noToken(DATA) }));
  assert.equal((await fetchArtifact(P, { fetch: f })).url, EXT);
  f = mockFetch(routes({ url: DIRECT }, { [DIRECT]: redirect(EXT), [EXT]: noToken(DATA) }));
  assert.equal((await fetchArtifact(P, { fetch: f })).url, DIRECT);
});

// ---------------------------------------------------------------- redaction

test('redaction: every non-empty secret is removed, including 1-3 character ones', () => {
  for (const secret of ['k', 'k9', 'a/b', 'abc', 'longer-token']) {
    const text = `failed: Bearer ${secret} url=${encodeURIComponent(secret)} b64=${Buffer.from(secret).toString('base64')}`;
    const out = redactSecrets(text, [secret]);
    assert.ok(!out.includes(`Bearer ${secret}`), `${secret}: ${out}`);
    assert.ok(!out.includes(Buffer.from(secret).toString('base64')), `${secret}: ${out}`);
    assert.match(out, /\[REDACTED\]/);
  }
  assert.equal(redactSecrets('nothing to hide', ['', null, 7]), 'nothing to hide');
  const err = sanitizeError(new Error('auth failed for t0k at host'), ['t0k']);
  assert.ok(!err.message.includes('t0k') && !err.stack.includes('t0k'));
});

test('redaction: short tokens are scrubbed from fetchArtifact diagnostics', async (t) => {
  const ws = await tempDir(t);
  const cfg = { sources: { f: { type: 'raw', url: 'https://files.example.test/x.bin' } } };
  // The refused non-https redirect target embeds the token in the diagnostic.
  for (const token of ['q9', 'q']) {
    const f = mockFetch({ 'https://files.example.test/x.bin': redirect(`http://files.example.test/${token}`) });
    await assert.rejects(fetchArtifact({ config: cfg, workspace: ws, source: 'f', sha256: sha256(DATA), token }, { fetch: f }), (e) => {
      assert.equal(e.code, 'INSECURE_REDIRECT');
      assert.ok(!e.message.includes(`/${token}`) && !String(e.stack).includes(`/${token}`), e.message);
      assert.ok(e.message.includes('[REDACTED]'), e.message);
      return true;
    });
  }
});

// ---------------------------------------------------------------- zero-progress writes

test('streamToFile: a write that makes no progress fails instead of spinning', async (t) => {
  const dir = await tempDir(t);
  const probe = await open(join(dir, 'probe'), 'w');
  const proto = Object.getPrototypeOf(probe);
  await probe.close();
  let calls = 0;
  t.mock.method(proto, 'write', async () => {
    calls++;
    return { bytesWritten: 0 };
  });
  await assert.rejects(streamToFile([Buffer.from('abc')], join(dir, 'out'), { maxBytes: 10 }), { code: 'WRITE_FAILED' });
  assert.equal(calls, 1);
});

// ---------------------------------------------------------------- manifest permissions

test('manifest: pending copy is restricted to 0600 before publication even when the original is broader', async (t) => {
  const ws = await tempDir(t);
  const cfg = { sources: { f: { type: 'raw', url: 'https://files.example.test/x.bin' } } };
  const run = () =>
    fetchArtifact({ config: cfg, workspace: ws, source: 'f', sha256: sha256(DATA) }, { fetch: body(DATA) });
  const manifest = join(ws, 'manifest.jsonl');
  // Broad (POSIX) or read-only (Windows: chmod only toggles the read-only attribute) existing manifest.
  for (const mode of [0o666, 0o444]) {
    await rm(manifest, { force: true });
    await writeFile(manifest, '');
    await chmod(manifest, mode);
    const entry = await run();
    const st = await stat(manifest);
    if (process.platform === 'win32') assert.ok(st.mode & 0o200, 'published manifest is writable, not read-only');
    else assert.equal(st.mode & 0o777, 0o600);
    assert.deepEqual(await readManifest(ws), [entry]);
  }
  assert.ok((await readFile(manifest, 'utf8')).endsWith('\n'));
});

// Named imports of node:fs/promises in src are live bindings of the builtin: mock the default export and
// sync them, then restore and sync again when the test ends.
function mockFs(t, name, impl) {
  const original = fsp[name];
  const mock = t.mock.method(fsp, name, (...args) => impl(original, ...args));
  syncBuiltinESMExports();
  t.after(() => {
    mock.mock.restore();
    syncBuiltinESMExports();
  });
}

const isManifest = (p) => String(p).endsWith(`${sep}manifest.jsonl`) && !String(p).includes('.lock');
const eperm = () => Object.assign(new Error('EPERM: operation not permitted, rename (injected)'), { code: 'EPERM' });

async function manifestFixture(t, mode) {
  const ws = await tempDir(t);
  const manifest = join(ws, 'manifest.jsonl');
  const original = JSON.stringify({ id: 'earlier' }) + '\n';
  await writeFile(manifest, original);
  await chmod(manifest, mode);
  const before = (await stat(manifest)).mode & 0o777;
  const cfg = { sources: { f: { type: 'raw', url: 'https://files.example.test/x.bin' } } };
  const run = () => fetchArtifact({ config: cfg, workspace: ws, source: 'f', sha256: sha256(DATA) }, { fetch: body(DATA) });
  const assertUntouched = async () => {
    assert.equal(await readFile(manifest, 'utf8'), original);
    assert.equal((await stat(manifest)).mode & 0o777, before, 'manifest mode (read-only attribute) is unchanged');
    await assert.rejects(stat(manifest + '.lock'), { code: 'ENOENT' });
    assert.deepEqual(await readdir(join(ws, 'staging')), [], 'staged artifact is removed');
  };
  return { ws, manifest, original, run, assertUntouched };
}

test('manifest: failed replacement keeps original contents, mode and read-only state; lock and staging cleaned', async (t) => {
  for (const mode of [0o444, 0o644]) {
    await t.test(`mode ${mode.toString(8)}`, async (t) => {
      const fx = await manifestFixture(t, mode);
      let injected = 0;
      mockFs(t, 'rename', (rename, from, to) => {
        if (isManifest(to)) {
          injected++;
          throw eperm();
        }
        return rename(from, to);
      });
      await assert.rejects(fx.run(), (err) => {
        assert.match(err.message, /EPERM/);
        assert.doesNotMatch(err.message, /restore/);
        return true;
      });
      assert.equal(injected, 1);
      await fx.assertUntouched();
    });
  }
});

test('manifest: a failure to restore the read-only attribute is surfaced alongside the original error', { skip: process.platform !== 'win32' && 'Windows read-only attribute' }, async (t) => {
  const fx = await manifestFixture(t, 0o444);
  mockFs(t, 'rename', (rename, from, to) => {
    if (isManifest(to)) throw eperm();
    return rename(from, to);
  });
  mockFs(t, 'chmod', (chmod, p, mode) => {
    if (isManifest(p) && !(mode & 0o200)) throw Object.assign(new Error('EACCES: restore denied (injected)'), { code: 'EACCES' });
    return chmod(p, mode);
  });
  await assert.rejects(fx.run(), (err) => {
    assert.match(err.message, /^EPERM: operation not permitted, rename \(injected\)/, 'original error comes first');
    assert.match(err.message, /failed to restore the read-only attribute of manifest\.jsonl: EACCES: restore denied/);
    return true;
  });
  assert.equal(await readFile(fx.manifest, 'utf8'), fx.original);
  await assert.rejects(stat(fx.manifest + '.lock'), { code: 'ENOENT' });
  assert.deepEqual(await readdir(join(fx.ws, 'staging')), []);
});

test('manifest: successful replacement of read-only and writable manifests appends the entry', async (t) => {
  for (const mode of [0o444, 0o644]) {
    const fx = await manifestFixture(t, mode);
    const entry = await fx.run();
    assert.deepEqual(await readManifest(fx.ws), [{ id: 'earlier' }, entry]);
    const st = await stat(fx.manifest);
    if (process.platform === 'win32') assert.ok(st.mode & 0o200, 'published manifest is writable');
    else assert.equal(st.mode & 0o777, 0o600);
    await assert.rejects(stat(fx.manifest + '.lock'), { code: 'ENOENT' });
  }
});

// ---------------------------------------------------------------- refs

test('refs: symbolic refs and refs/ prefixes are rejected case-insensitively', () => {
  for (const ref of ['HEAD', 'head', 'Head', 'fetch_head', 'Orig_Head', 'merge_head', 'cherry_pick_head', 'REFS/tags/v1', 'Refs/heads/main']) {
    assert.throws(() => parseRef(ref), { code: 'INVALID_REF' }, ref);
  }
  for (const ref of ['header', 'v1-head', 'HEADS', 'release/head']) assert.equal(parseRef(ref).value, ref);
});
