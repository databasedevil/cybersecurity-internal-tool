// Uses the real git binary against a local repository; the https URL is rewritten to file:// by an
// injected runner, so the test is fully offline while exercising the production command sequence.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readdir, readFile, writeFile, mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { test } from 'node:test';
import { fetchArtifact } from '../src/fetch.mjs';
import { defaultRunGit } from '../src/providers/git.mjs';
import { gitBlobSha1, readManifest, sha256, tempDir } from './helpers.mjs';

const REPO_URL = 'https://git.example.test/sec/policies.git';
const config = { sources: { pol: { type: 'git', url: REPO_URL } } };

const sh = (cwd, ...args) =>
  execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.test', '-c', 'commit.gpgsign=false', '-c', 'tag.gpgsign=false', ...args], {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: process.platform === 'win32' ? 'NUL' : '/dev/null' },
  }).trim();

const POLICY = 'deny: all\n';
async function makeRepo(t) {
  const root = await tempDir(t, 'afetch-src-');
  const repo = join(root, 'src');
  await mkdir(join(repo, 'policies'), { recursive: true });
  sh(root, 'init', '-q', '-b', 'main', repo);
  await writeFile(join(repo, 'policies', 'base.yml'), POLICY);
  await writeFile(join(repo, 'big.bin'), Buffer.alloc(4096, 7));
  sh(repo, 'add', '.');
  // A symlink and a gitlink entry, created in the index without touching the filesystem.
  const linkBlob = execFileSync('git', ['hash-object', '-w', '--stdin'], { cwd: repo, input: '/etc/passwd' }).toString().trim();
  sh(repo, 'update-index', '--add', '--cacheinfo', `120000,${linkBlob},link.yml`);
  sh(repo, 'update-index', '--add', '--cacheinfo', `160000,${'e'.repeat(40)},vendor/sub`);
  sh(repo, 'commit', '-q', '-m', 'one');
  const first = sh(repo, 'rev-parse', 'HEAD');
  sh(repo, 'tag', '-a', '-m', 'release', 'v1.0');
  await writeFile(join(repo, 'policies', 'base.yml'), 'deny: none\n');
  sh(repo, 'commit', '-q', '-am', 'two');
  sh(repo, 'config', 'uploadpack.allowAnySHA1InWant', 'true');
  return { repo, first, fileUrl: pathToFileURL(repo).href };
}

/** Runner that maps the https repo URL to the local fixture and permits file:// for the test only. */
function localRunner(fileUrl, seen) {
  return (args, opts) => {
    seen?.push({ args: [...args], env: { ...opts.env } });
    const mapped = args.map((a) => (a === REPO_URL ? fileUrl : a));
    return defaultRunGit(['-c', 'protocol.file.allow=always', ...mapped], { ...opts, env: { ...opts.env, GIT_ALLOW_PROTOCOL: 'https:file' } });
  };
}

test('git: annotated tag + path, no checkout, blob verified', async (t) => {
  const fixture = await makeRepo(t);
  const ws = await tempDir(t);
  const seen = [];
  const entry = await fetchArtifact(
    { config, workspace: ws, source: 'pol', ref: 'v1.0', path: 'policies/base.yml', sha256: sha256(POLICY), token: 'git-token-value' },
    { runGit: localRunner(fixture.fileUrl, seen) },
  );
  assert.equal(entry.type, 'git');
  assert.equal(entry.commit, fixture.first);
  assert.equal(entry.gitBlob, gitBlobSha1(POLICY));
  assert.equal(entry.url, REPO_URL);
  assert.equal(await readFile(join(ws, entry.localPath), 'utf8'), POLICY);
  // Staging dir contains only the artifact; the bare repo and scratch dirs are removed.
  assert.deepEqual(await readdir(join(ws, entry.localPath, '..')), ['base.yml']);
  // Token is never on the command line; it is scoped to the repo URL via env config.
  for (const s of seen) {
    assert.ok(!s.args.join(' ').includes('git-token-value'));
    assert.ok(s.args.includes('protocol.allow=never'));
    assert.ok(s.args.includes('http.followRedirects=false'));
    assert.equal(s.env.GIT_ALLOW_PROTOCOL, 'https');
    assert.equal(s.env.GIT_CONFIG_KEY_0, `http.${REPO_URL}.extraHeader`);
    assert.equal(s.env.GIT_TERMINAL_PROMPT, '0');
  }
  const fetchCall = seen.find((s) => s.args.includes('fetch'));
  assert.ok(fetchCall.args.includes('--depth=1'));
  assert.ok(fetchCall.args.includes('+refs/tags/v1.0:refs/fetched/target'));
  assert.ok(!seen.some((s) => s.args.includes('checkout') || s.args.includes('clone')));
  assert.ok(!JSON.stringify(await readManifest(ws)).includes('git-token-value'));
});

test('git: full sha ref', async (t) => {
  const fixture = await makeRepo(t);
  const ws = await tempDir(t);
  const entry = await fetchArtifact(
    { config, workspace: ws, source: 'pol', ref: fixture.first.toUpperCase(), path: 'policies/base.yml' },
    { runGit: localRunner(fixture.fileUrl) },
  );
  assert.equal(entry.commit, fixture.first);
  assert.equal(entry.sha256Verified, false);
});

test('git: failure paths clean up and record nothing', async (t) => {
  const fixture = await makeRepo(t);
  const ws = await tempDir(t);
  const run = { runGit: localRunner(fixture.fileUrl) };
  const p = { config, workspace: ws, source: 'pol', ref: 'v1.0' };
  await assert.rejects(fetchArtifact({ ...p, path: 'link.yml' }, run), { code: 'NOT_A_FILE' });
  await assert.rejects(fetchArtifact({ ...p, path: 'vendor/sub' }, run), { code: 'NOT_A_FILE' });
  await assert.rejects(fetchArtifact({ ...p, path: 'policies' }, run), { code: 'NOT_A_FILE' });
  await assert.rejects(fetchArtifact({ ...p, path: 'missing.txt' }, run), { code: 'NOT_FOUND' });
  await assert.rejects(fetchArtifact({ ...p, path: 'policies/base.yml', sha256: 'd'.repeat(64) }, run), { code: 'CHECKSUM_MISMATCH' });
  await assert.rejects(fetchArtifact({ ...p, path: 'big.bin' }, { ...run, limits: { maxBytes: 1000 } }), { code: 'TOO_LARGE' });
  await assert.rejects(fetchArtifact({ ...p, ref: 'v404', path: 'policies/base.yml' }, run), { code: 'GIT_FETCH_FAILED' });
  await assert.rejects(fetchArtifact({ ...p, path: 'policies/base.yml' }, { ...run, limits: { maxRepoBytes: 10 } }), { code: 'TOO_LARGE' });
  await assert.rejects(fetchArtifact({ ...p, asset: 'x', path: 'a', sha256: 'a'.repeat(64) }, run), { code: 'INVALID_REQUEST' });
  assert.deepEqual(await readdir(join(ws, 'staging')), []);
  assert.deepEqual(await readManifest(ws), []);
});

test('git: production runner refuses non-https transport even if URL were swapped', async (t) => {
  const fixture = await makeRepo(t);
  const ws = await tempDir(t);
  // Map the URL to file:// but keep the hardened env/config: git itself must refuse.
  const runGit = (args, opts) => defaultRunGit(args.map((a) => (a === REPO_URL ? fixture.fileUrl : a)), opts);
  await assert.rejects(fetchArtifact({ config, workspace: ws, source: 'pol', ref: 'v1.0', path: 'policies/base.yml' }, { runGit }), {
    code: 'GIT_FETCH_FAILED',
  });
});

test('git runner waits for stdout consumers and propagates sink failures', async (t) => {
  const { repo } = await makeRepo(t);
  const data = Buffer.alloc(2 ** 21, 42);
  const oid = execFileSync('git', ['hash-object', '-w', '--stdin'], { cwd: repo, input: data }).toString().trim();
  const args = ['-C', repo, 'cat-file', 'blob', oid];
  let pending = false;
  let bytes = 0;
  const result = await defaultRunGit(args, {
    env: process.env,
    async onStdout(chunk) {
      assert.equal(pending, false);
      pending = true;
      await new Promise((resolve) => setImmediate(resolve));
      bytes += chunk.length;
      pending = false;
    },
  });
  assert.equal(result.code, 0);
  assert.equal(bytes, data.length);
  await assert.rejects(defaultRunGit(args, {
    env: process.env,
    async onStdout() { throw new Error('failed sink'); },
  }), /failed sink/);
});

test('git aborts cat-file on staging failure and waits for shutdown', async (t) => {
  const fixture = await makeRepo(t);
  const workspace = await tempDir(t);
  const run = localRunner(fixture.fileUrl);
  let stopped = false;
  const runGit = async (args, opts) => {
    if (!opts.onStdout) return run(args, opts);
    await opts.onStdout(Buffer.alloc(8192));
    await new Promise((resolve) => opts.signal.addEventListener('abort', resolve, { once: true }));
    await new Promise((resolve) => setImmediate(resolve));
    stopped = true;
    return { code: 1, stderr: 'aborted' };
  };
  await assert.rejects(fetchArtifact(
    { config, workspace, source: 'pol', ref: 'v1.0', path: 'big.bin' },
    { runGit, limits: { maxBytes: 4096, timeoutMs: 10000 } },
  ), { code: 'TOO_LARGE' });
  assert.equal(stopped, true);
  assert.deepEqual(await readdir(join(workspace, 'staging')), []);
});
