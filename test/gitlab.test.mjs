import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { fetchArtifact } from '../src/fetch.mjs';
import { gitlabTreeUrl } from '../src/providers/gitlab.mjs';
import { body, gitBlobSha1, json, mockFetch, readManifest, redirect, sha256, tempDir } from './helpers.mjs';

const HOST = 'https://gitlab.corp.test';
const PROJ = `${HOST}/api/v4/projects/${encodeURIComponent('sec/tools/scanner')}`;
const WEB = `${HOST}/sec/tools/scanner`;
const COMMIT = 'a'.repeat(40);
const FILE = Buffer.from('rules: []\n');
const config = { sources: { gl: { type: 'gitlab', url: `${HOST}/sec/tools/scanner` } } };
const FILES = `${PROJ}/repository/files/${encodeURIComponent('conf/rules.yml')}`;
const TREE = gitlabTreeUrl(PROJ, 'conf', COMMIT, 1);

function routes({ content = FILE, blob = gitBlobSha1(FILE), headers, tree } = {}) {
  const h = headers ?? {
    'x-gitlab-size': String(FILE.length),
    'x-gitlab-blob-id': blob,
    'x-gitlab-content-sha256': sha256(FILE),
    'x-gitlab-file-path': 'conf/rules.yml',
    'x-gitlab-commit-id': COMMIT,
  };
  return {
    [`${PROJ}/repository/tags/v3.1`]: json({ name: 'v3.1', commit: { id: COMMIT } }),
    [`${PROJ}/repository/commits/${COMMIT}`]: json({ id: COMMIT }),
    [TREE]: json(tree ?? [{ id: gitBlobSha1(FILE), name: 'rules.yml', type: 'blob', path: 'conf/rules.yml', mode: '100644' }]),
    [`HEAD ${FILES}?ref=${COMMIT}`]: () => new Response(null, { status: 200, headers: h }),
    [`${FILES}/raw?ref=${COMMIT}`]: body(content),
  };
}
const P = (ws, extra = {}) => ({ config, workspace: ws, source: 'gl', ref: 'v3.1', path: 'conf/rules.yml', ...extra });

test('gitlab: path+tag on self-managed host with nested groups', async (t) => {
  const ws = await tempDir(t);
  const f = mockFetch(routes());
  const entry = await fetchArtifact(P(ws, { sha256: sha256(FILE), token: 'glpat-xyz' }), { fetch: f });
  assert.equal(entry.commit, COMMIT);
  assert.equal(entry.gitBlob, gitBlobSha1(FILE));
  assert.equal(entry.url, `${WEB}/-/blob/${COMMIT}/conf/rules.yml`);
  assert.deepEqual(await readFile(join(ws, entry.localPath)), FILE);
  assert.ok(f.calls.every((c) => c.headers.authorization === 'Bearer glpat-xyz'));
  assert.equal(f.calls.filter((c) => c.url === `${PROJ}/repository/tags/v3.1`).length, 2, 'tag re-resolved after download');
});

test('gitlab: full sha ref and blob mismatch', async (t) => {
  const ws = await tempDir(t);
  const entry = await fetchArtifact(P(ws, { ref: COMMIT }), { fetch: mockFetch(routes()) });
  assert.equal(entry.commit, COMMIT);
  await assert.rejects(fetchArtifact(P(ws, { ref: COMMIT }), { fetch: mockFetch(routes({ blob: 'f'.repeat(40) })) }), { code: 'BLOB_MISMATCH' });
  const tampered = Buffer.from('rules: [x]');
  await assert.rejects(fetchArtifact(P(ws, { ref: COMMIT }), { fetch: mockFetch(routes({ content: tampered })) }), (e) =>
    ['SIZE_MISMATCH', 'BLOB_MISMATCH'].includes(e.code),
  );
  const r = routes();
  r[`${PROJ}/repository/commits/${COMMIT}`] = json({ id: 'b'.repeat(40) });
  await assert.rejects(fetchArtifact(P(ws, { ref: COMMIT }), { fetch: mockFetch(r) }), { code: 'REF_MISMATCH' });
});

test('gitlab: blob verified from the tree even without size/blob headers', async (t) => {
  const ws = await tempDir(t);
  const entry = await fetchArtifact(P(ws), { fetch: mockFetch(routes({ headers: {} })) });
  assert.equal(entry.gitBlob, gitBlobSha1(FILE));
  const evil = Buffer.from('rules: [evil, more]\n');
  await assert.rejects(fetchArtifact(P(ws), { fetch: mockFetch(routes({ headers: {}, content: evil })) }), { code: 'BLOB_MISMATCH' });
  assert.equal((await readdir(join(ws, 'staging'))).length, 1, 'only the first, valid fetch remains');
});

test('gitlab: invalid or inconsistent integrity metadata fails', async (t) => {
  const ws = await tempDir(t);
  const base = { 'x-gitlab-size': String(FILE.length), 'x-gitlab-blob-id': gitBlobSha1(FILE) };
  for (const [headers, code] of [
    [{ ...base, 'x-gitlab-blob-id': 'nothex' }, 'BAD_RESPONSE'],
    [{ ...base, 'x-gitlab-size': '-1' }, 'BAD_RESPONSE'],
    [{ ...base, 'x-gitlab-content-sha256': 'zz' }, 'BAD_RESPONSE'],
    [{ ...base, 'x-gitlab-content-sha256': 'e'.repeat(64) }, 'BLOB_MISMATCH'],
    [{ ...base, 'x-gitlab-file-path': 'other.yml' }, 'BAD_RESPONSE'],
    [{ ...base, 'x-gitlab-commit-id': 'c'.repeat(40) }, 'REF_MISMATCH'],
  ]) {
    await assert.rejects(fetchArtifact(P(ws), { fetch: mockFetch(routes({ headers })) }), { code }, JSON.stringify(headers));
  }
  // Tree entry without a valid id.
  const tree = [{ id: 'nope', name: 'rules.yml', type: 'blob', path: 'conf/rules.yml', mode: '100644' }];
  await assert.rejects(fetchArtifact(P(ws), { fetch: mockFetch(routes({ tree })) }), { code: 'BAD_RESPONSE' });
});

test('gitlab: symlinks, submodules and missing entries are rejected before download', async (t) => {
  const ws = await tempDir(t);
  for (const [entry, code] of [
    [{ type: 'blob', mode: '120000' }, 'NOT_A_FILE'],
    [{ type: 'commit', mode: '160000' }, 'NOT_A_FILE'],
    [{ type: 'tree', mode: '040000' }, 'NOT_A_FILE'],
    [{ path: 'conf/other.yml' }, 'NOT_FOUND'],
  ]) {
    const tree = [{ id: gitBlobSha1(FILE), name: 'rules.yml', type: 'blob', path: 'conf/rules.yml', mode: '100644', ...entry }];
    const f = mockFetch(routes({ tree }));
    await assert.rejects(fetchArtifact(P(ws), { fetch: f }), { code });
    assert.ok(!f.calls.some((c) => c.url.includes('/raw?')));
  }
});

test('gitlab: tree lookup paginates', async (t) => {
  const ws = await tempDir(t);
  const r = routes();
  const filler = Array.from({ length: 100 }, (_, i) => ({ id: '0'.repeat(40), name: `f${i}`, type: 'blob', path: `conf/f${i}`, mode: '100644' }));
  r[TREE] = json(filler);
  r[gitlabTreeUrl(PROJ, 'conf', COMMIT, 2)] = json([{ id: gitBlobSha1(FILE), name: 'rules.yml', type: 'blob', path: 'conf/rules.yml', mode: '100755' }]);
  assert.equal((await fetchArtifact(P(ws), { fetch: mockFetch(r) })).gitBlob, gitBlobSha1(FILE));
});

test('gitlab: LFS pointers refused; large files rejected before download', async (t) => {
  const ws = await tempDir(t);
  const pointer = Buffer.from(`version https://git-lfs.github.com/spec/v1\noid sha256:${'a'.repeat(64)}\nsize 99\n`);
  const tree = [{ id: gitBlobSha1(pointer), name: 'rules.yml', type: 'blob', path: 'conf/rules.yml', mode: '100644' }];
  await assert.rejects(fetchArtifact(P(ws), { fetch: mockFetch(routes({ content: pointer, tree, headers: {} })) }), { code: 'LFS_POINTER' });
  const f = mockFetch(routes({ headers: { 'x-gitlab-size': '5000', 'x-gitlab-blob-id': gitBlobSha1(FILE) } }));
  await assert.rejects(fetchArtifact(P(ws), { fetch: f, limits: { maxBytes: 100 } }), { code: 'TOO_LARGE' });
  assert.ok(!f.calls.some((c) => c.url.includes('/raw?')));
});

test('gitlab: metadata/raw redirects are refused; tag movement detected', async (t) => {
  const ws = await tempDir(t);
  const r = routes();
  r[`${PROJ}/repository/tags/v3.1`] = redirect(`${HOST}/api/v4/projects/evil%2Fp/repository/tags/v3.1`, 301);
  await assert.rejects(fetchArtifact(P(ws), { fetch: mockFetch(r) }), { code: 'UNEXPECTED_REDIRECT' });
  const r2 = routes();
  r2[`${FILES}/raw?ref=${COMMIT}`] = redirect(`${HOST}/evil/raw`);
  await assert.rejects(fetchArtifact(P(ws), { fetch: mockFetch(r2) }), { code: 'UNEXPECTED_REDIRECT' });
  const r3 = routes();
  let n = 0;
  r3[`${PROJ}/repository/tags/v3.1`] = () => json({ name: 'v3.1', commit: { id: n++ ? 'b'.repeat(40) : COMMIT } })();
  await assert.rejects(fetchArtifact(P(ws), { fetch: mockFetch(r3) }), { code: 'REF_MOVED' });
  assert.deepEqual(await readManifest(ws), []);
});

const ASSET = Buffer.from('scanner binary');
const DIRECT = `${WEB}/-/releases/v3.1/downloads/scanner`;
const UPLOAD = `${WEB}/uploads/${'0123456789abcdef'.repeat(2)}/scanner`;
function releaseRoutes(link, release = {}) {
  return {
    [`${PROJ}/releases/v3.1`]: json({ tag_name: 'v3.1', commit: { id: COMMIT }, assets: { links: [link] }, ...release }),
    [`${PROJ}/repository/tags/v3.1`]: json({ name: 'v3.1', commit: { id: COMMIT } }),
    [DIRECT]: redirect(UPLOAD),
    [UPLOAD]: body(ASSET),
  };
}
const A = (ws, extra = {}) => ({ config, workspace: ws, source: 'gl', ref: 'v3.1', asset: 'scanner', sha256: sha256(ASSET), ...extra });

test('gitlab: release asset link on same project, checksum required and verified', async (t) => {
  const ws = await tempDir(t);
  const f = mockFetch(releaseRoutes({ name: 'scanner', url: UPLOAD, direct_asset_url: DIRECT }));
  const entry = await fetchArtifact(A(ws, { token: 'glpat-xyz' }), { fetch: f });
  assert.equal(entry.commit, COMMIT);
  assert.equal(entry.url, DIRECT);
  assert.deepEqual(await readFile(join(ws, entry.localPath)), ASSET);
  assert.ok(f.calls.every((c) => c.headers.authorization === 'Bearer glpat-xyz'));
});

test('gitlab: release asset link to external host is refused', async (t) => {
  const ws = await tempDir(t);
  const f = mockFetch(releaseRoutes({ name: 'scanner', url: 'https://external.example/scanner' }));
  await assert.rejects(fetchArtifact(A(ws, { token: 'glpat-xyz' }), { fetch: f }), { code: 'HOST_NOT_ALLOWED' });
  assert.ok(!f.calls.some((c) => c.url.startsWith('https://external.example')));
});

test('gitlab: unrelated same-host release URLs and redirects are refused', async (t) => {
  const ws = await tempDir(t);
  for (const url of [
    `${HOST}/other/project/-/releases/v3.1/downloads/scanner`,
    `${WEB}/-/releases/v9.9/downloads/scanner`,
    `${HOST}/uploads/xyz/scanner`,
    `${HOST}/sec/tools/scanner-evil/uploads/${'a'.repeat(32)}/scanner`,
    `${WEB}/-/raw/main/scanner`,
    `${UPLOAD}?inline=false`,
    'https://gitlab.corp.test:8443/sec/tools/scanner/-/releases/v3.1/downloads/scanner',
  ]) {
    const f = mockFetch(releaseRoutes({ name: 'scanner', url }));
    await assert.rejects(fetchArtifact(A(ws), { fetch: f }), (e) => ['URL_NOT_ALLOWED', 'HOST_NOT_ALLOWED'].includes(e.code), url);
    assert.equal(f.calls.length, 1, `no download attempted for ${url}`);
  }
  // Approved permalink redirecting to an unrelated path on the same host.
  const r = releaseRoutes({ name: 'scanner', url: DIRECT });
  r[DIRECT] = redirect(`${HOST}/other/project/uploads/${'a'.repeat(32)}/scanner`);
  await assert.rejects(fetchArtifact(A(ws), { fetch: mockFetch(r) }), { code: 'REDIRECT_NOT_ALLOWED' });
  // ... or to a different port.
  r[DIRECT] = redirect(`https://gitlab.corp.test:8443/sec/tools/scanner/uploads/${'a'.repeat(32)}/scanner`);
  await assert.rejects(fetchArtifact(A(ws), { fetch: mockFetch(r) }), { code: 'HOST_NOT_ALLOWED' });
});

test('gitlab: explicitly trusted download host gets no credentials', async (t) => {
  const ws = await tempDir(t);
  const cfg = { sources: { gl: { type: 'gitlab', url: WEB, redirectHosts: ['dl.example.test'] } } };
  const ext = 'https://dl.example.test/scanner/3.1/scanner';
  const r = releaseRoutes({ name: 'scanner', url: ext });
  r[ext] = ({ headers }) => {
    assert.equal(headers.get('authorization'), null);
    return body(ASSET)();
  };
  const entry = await fetchArtifact(A(ws, { config: cfg, token: 'glpat-xyz' }), { fetch: mockFetch(r) });
  assert.equal(entry.url, ext);
  // Generic package on this project is an approved endpoint.
  const pkg = `${PROJ}/packages/generic/scanner/3.1/scanner`;
  const r2 = releaseRoutes({ name: 'scanner', url: pkg });
  r2[pkg] = body(ASSET);
  assert.equal((await fetchArtifact(A(ws), { fetch: mockFetch(r2) })).url, pkg);
});

test('gitlab: release commit conflicting with tag, and tag movement, are refused', async (t) => {
  const ws = await tempDir(t);
  const f = mockFetch(releaseRoutes({ name: 'scanner', url: UPLOAD }, { commit: { id: 'c'.repeat(40) } }));
  await assert.rejects(fetchArtifact(A(ws), { fetch: f }), { code: 'REF_CONFLICT' });
  assert.ok(!f.calls.some((c) => c.url === UPLOAD));
  const r = releaseRoutes({ name: 'scanner', url: UPLOAD });
  let n = 0;
  r[`${PROJ}/repository/tags/v3.1`] = () => json({ name: 'v3.1', commit: { id: n++ ? 'b'.repeat(40) : COMMIT } })();
  await assert.rejects(fetchArtifact(A(ws), { fetch: mockFetch(r) }), { code: 'REF_MOVED' });
  assert.deepEqual(await readManifest(ws), []);
});
