import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { fetchArtifact } from '../src/fetch.mjs';
import { body, gitBlobSha1, json, mockFetch, redirect, sha256, tempDir } from './helpers.mjs';

const HOST = 'https://gitlab.corp.test';
const PROJ = `${HOST}/api/v4/projects/${encodeURIComponent('sec/tools/scanner')}`;
const COMMIT = 'a'.repeat(40);
const FILE = Buffer.from('rules: []\n');
const config = { sources: { gl: { type: 'gitlab', url: `${HOST}/sec/tools/scanner` } } };
const FILES = `${PROJ}/repository/files/${encodeURIComponent('conf/rules.yml')}`;

function routes({ content = FILE, blob = gitBlobSha1(FILE) } = {}) {
  return {
    [`${PROJ}/repository/tags/v3.1`]: json({ name: 'v3.1', commit: { id: COMMIT } }),
    [`${PROJ}/repository/commits/${COMMIT}`]: json({ id: COMMIT }),
    [`HEAD ${FILES}?ref=${COMMIT}`]: () =>
      new Response(null, { status: 200, headers: { 'x-gitlab-size': String(FILE.length), 'x-gitlab-blob-id': blob } }),
    [`${FILES}/raw?ref=${COMMIT}`]: body(content),
  };
}

test('gitlab: path+tag on self-managed host with nested groups', async (t) => {
  const ws = await tempDir(t);
  const f = mockFetch(routes());
  const entry = await fetchArtifact(
    { config, workspace: ws, source: 'gl', ref: 'v3.1', path: 'conf/rules.yml', sha256: sha256(FILE), token: 'glpat-xyz' },
    { fetch: f },
  );
  assert.equal(entry.commit, COMMIT);
  assert.equal(entry.gitBlob, gitBlobSha1(FILE));
  assert.equal(entry.url, `${FILES}/raw?ref=${COMMIT}`);
  assert.deepEqual(await readFile(join(ws, entry.localPath)), FILE);
  assert.ok(f.calls.every((c) => c.headers.authorization === 'Bearer glpat-xyz'));
});

test('gitlab: full sha ref and blob mismatch', async (t) => {
  const ws = await tempDir(t);
  const entry = await fetchArtifact({ config, workspace: ws, source: 'gl', ref: COMMIT, path: 'conf/rules.yml' }, { fetch: mockFetch(routes()) });
  assert.equal(entry.commit, COMMIT);
  await assert.rejects(
    fetchArtifact({ config, workspace: ws, source: 'gl', ref: COMMIT, path: 'conf/rules.yml' }, { fetch: mockFetch(routes({ blob: 'f'.repeat(40) })) }),
    { code: 'BLOB_MISMATCH' },
  );
  const r = routes();
  r[`${PROJ}/repository/commits/${COMMIT}`] = json({ id: 'b'.repeat(40) });
  await assert.rejects(fetchArtifact({ config, workspace: ws, source: 'gl', ref: COMMIT, path: 'conf/rules.yml' }, { fetch: mockFetch(r) }), {
    code: 'REF_MISMATCH',
  });
});

const ASSET = Buffer.from('scanner binary');
const DIRECT = `${HOST}/sec/tools/scanner/-/releases/v3.1/downloads/scanner`;
function releaseRoutes(link) {
  return {
    [`${PROJ}/releases/v3.1`]: json({ tag_name: 'v3.1', commit: { id: COMMIT }, assets: { links: [link] } }),
    [DIRECT]: redirect(`${HOST}/uploads/xyz/scanner`),
    [`${HOST}/uploads/xyz/scanner`]: body(ASSET),
  };
}

test('gitlab: release asset link on same host, checksum required and verified', async (t) => {
  const ws = await tempDir(t);
  const f = mockFetch(releaseRoutes({ name: 'scanner', url: 'https://ignored.test/x', direct_asset_url: DIRECT }));
  const entry = await fetchArtifact(
    { config, workspace: ws, source: 'gl', ref: 'v3.1', asset: 'scanner', sha256: sha256(ASSET), token: 'glpat-xyz' },
    { fetch: f },
  );
  assert.equal(entry.commit, COMMIT);
  assert.equal(entry.url, DIRECT);
  assert.deepEqual(await readFile(join(ws, entry.localPath)), ASSET);
});

test('gitlab: release asset link to external host is refused', async (t) => {
  const ws = await tempDir(t);
  const f = mockFetch(releaseRoutes({ name: 'scanner', url: 'https://external.example/scanner' }));
  await assert.rejects(
    fetchArtifact({ config, workspace: ws, source: 'gl', ref: 'v3.1', asset: 'scanner', sha256: sha256(ASSET), token: 'glpat-xyz' }, { fetch: f }),
    { code: 'HOST_NOT_ALLOWED' },
  );
  assert.ok(!f.calls.some((c) => c.url.startsWith('https://external.example')));
});
