import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fetchArtifact } from '../src/fetch.mjs';
import { parseRef, parseRepoPath, resolveSource, safeLocalName } from '../src/validate.mjs';
import { redactUrl } from '../src/util.mjs';
import { mockFetch, tempDir } from './helpers.mjs';

const gh = { sources: { gh: { type: 'github', url: 'https://github.com/acme/tools' } } };

test('source allowlist: unknown alias and prototype keys are rejected', async (t) => {
  const ws = await tempDir(t);
  for (const source of ['nope', '__proto__', 'constructor', 'toString', '../gh', '']) {
    await assert.rejects(
      fetchArtifact({ config: gh, workspace: ws, source, path: 'a', ref: 'v1' }, { fetch: mockFetch({}) }),
      (e) => ['SOURCE_NOT_ALLOWED', 'INVALID_SOURCE'].includes(e.code),
      source,
    );
  }
});

test('source URLs: https only, no credentials/query/fragment, correct shape', () => {
  const bad = [
    { type: 'github', url: 'http://github.com/a/b' },
    { type: 'github', url: 'https://user:pw@github.com/a/b' },
    { type: 'github', url: 'https://github.com/a/b?x=1' },
    { type: 'github', url: 'https://github.com/a/b#x' },
    { type: 'github', url: 'https://github.com/a' },
    { type: 'github', url: 'https://github.com/a/b/c' },
    { type: 'github', url: 'https://github.com/a/b.git' },
    { type: 'gitlab', url: 'https://gitlab.com/a' },
    { type: 'gitlab', url: 'https://gitlab.com/a/b/-/tree/main' },
    { type: 'raw', url: 'https://x.test/' },
    { type: 'git', url: 'file:///etc/repo' },
    { type: 'git', url: 'ssh://git@x.test/repo' },
    { type: 'svn', url: 'https://x.test/a/b' },
    { type: 'raw', url: 'https://x.test/a', redirectHosts: ['https://evil'] },
  ];
  for (const entry of bad) assert.throws(() => resolveSource({ sources: { s: entry } }, 's'), undefined, JSON.stringify(entry));
  const gl = resolveSource({ sources: { s: { type: 'gitlab', url: 'https://git.corp.test/grp/sub/proj' } } }, 's');
  assert.equal(gl.projectPath, 'grp/sub/proj');
});

test('refs: full sha or tag only', () => {
  assert.deepEqual(parseRef('A'.repeat(40)), { kind: 'sha', value: 'a'.repeat(40) });
  assert.deepEqual(parseRef('v1.2.3'), { kind: 'tag', value: 'v1.2.3' });
  assert.deepEqual(parseRef('release/2026.1'), { kind: 'tag', value: 'release/2026.1' });
  for (const r of ['A'.repeat(64), 'abc1234', '', '-v1', 'v1..2', 'refs/heads/main', 'HEAD', 'v1 2', 'v1~1', 'v1^', 'a:b', 'v1.lock', '.hidden', 'x/', 'v1@{0}']) {
    assert.throws(() => parseRef(r), undefined, r);
  }
});

test('paths: no traversal, absolute, backslash, pathspec magic', () => {
  assert.equal(parseRepoPath('dir/file.txt'), 'dir/file.txt');
  for (const p of ['', '/etc/passwd', '../x', 'a/../b', 'a//b', './a', 'a\\b', 'C:/x', '.git/config', 'a/.GIT/x', ':(glob)x', 'a*', 'a\u0000b', 'a\nb']) {
    assert.throws(() => parseRepoPath(p), undefined, JSON.stringify(p));
  }
});

test('local names are sanitized', () => {
  assert.equal(safeLocalName('../../evil.sh'), 'evil.sh');
  assert.equal(safeLocalName('CON'), '_CON');
  assert.equal(safeLocalName('...'), 'artifact');
  assert.equal(safeLocalName('a b;rm -rf.txt'), 'a_b_rm_-rf.txt');
  assert.equal(safeLocalName('x.partial'), 'x.partial_');
});

test('redactUrl strips credentials and sensitive query values', () => {
  assert.equal(
    redactUrl('https://u:p@h.test/x?ref=abc&X-Amz-Signature=s&token=t#frag'),
    'https://h.test/x?ref=abc&X-Amz-Signature=REDACTED&token=REDACTED',
  );
});

test('request shape errors', async (t) => {
  const ws = await tempDir(t);
  const f = mockFetch({});
  const cases = [
    [{ ref: 'a'.repeat(64), path: 'a' }, 'INVALID_REF'],
    [{ ref: 'v1' }, 'INVALID_REQUEST'], // neither path nor asset
    [{ ref: 'v1', path: 'a', asset: 'b' }, 'INVALID_REQUEST'],
    [{ path: 'a' }, 'INVALID_REF'],
    [{ ref: 'a'.repeat(40), asset: 'x.zip', sha256: 'a'.repeat(64) }, 'INVALID_REF'],
    [{ ref: 'v1', asset: 'x.zip' }, 'CHECKSUM_REQUIRED'],
    [{ ref: 'v1', asset: '../x.zip', sha256: 'a'.repeat(64) }, 'INVALID_ASSET'],
    [{ ref: 'v1', path: 'a', sha256: 'xyz' }, 'INVALID_CHECKSUM'],
    [{ ref: 'v1', path: 'a', token: 'bad\ntoken' }, 'INVALID_TOKEN'],
  ];
  for (const [extra, code] of cases) {
    await assert.rejects(fetchArtifact({ config: gh, workspace: ws, source: 'gh', ...extra }, { fetch: f }), { code }, JSON.stringify(extra));
  }
  await assert.rejects(fetchArtifact({ config: gh, source: 'gh', ref: 'v1', path: 'a' }, { fetch: f }), { code: 'INVALID_WORKSPACE' });
  await assert.rejects(
    fetchArtifact({ config: gh, workspace: ws, source: 'gh', ref: 'v1', path: 'a' }, { fetch: f, limits: { bogus: 1 } }),
    { code: 'INVALID_OPTIONS' },
  );
  assert.equal(f.calls.length, 0);
});
