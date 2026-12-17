import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REPO_CLI = path.join(REPO_ROOT, 'bin', 'fetch-artifact.mjs');
const SAMPLE_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

/**
 * Runs a Node script and captures exitCode, stdout, and stderr without throwing on non-zero exit.
 * @param {string} scriptPath
 * @param {string[]} args
 * @param {{ cwd?: string, env?: Record<string, string | undefined> }} [options]
 */
async function runNode(scriptPath, args, options = {}) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [scriptPath, ...args], {
      cwd: options.cwd ?? REPO_ROOT,
      env: options.env ?? process.env,
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return {
      code: typeof err.code === 'number' ? err.code : 1,
      stdout: err.stdout ?? '',
      stderr: err.stderr ?? '',
    };
  }
}

describe('CLI lazy backend loading', () => {
  it('prints help and exits 0 without loading backend', async () => {
    const res = await runNode(REPO_CLI, ['--help']);
    assert.equal(res.code, 0);
    assert.match(res.stdout, /Usage:/);
    assert.match(res.stdout, /fetch-artifact/);
    assert.match(res.stdout, /40-hex/);
    assert.match(res.stdout, /redirectHosts/);
    assert.match(res.stdout, /username/);
    assert.doesNotMatch(res.stdout, /ARTIFACT_TOKEN|GITHUB_TOKEN|GITLAB_TOKEN/);
    assert.equal(res.stderr, '');
  });

  it('prints version and exits 0 without loading backend', async () => {
    const res = await runNode(REPO_CLI, ['-v']);
    assert.equal(res.code, 0);
    assert.match(res.stdout, /^fetch-artifact v\d+\.\d+\.\d+/);
    assert.equal(res.stderr, '');
  });

  it('fails validation before attempting to import ../src/fetch.mjs', async () => {
    const res = await runNode(REPO_CLI, ['--config', 'sources.example.json', '--source', 'example-raw']);
    assert.equal(res.code, 2);
    assert.match(res.stderr, /Missing required '--sha256/);

    const hex64Res = await runNode(REPO_CLI, [
      '--config',
      'sources.example.json',
      '--source',
      'example-git',
      '--path',
      'policies/baseline.json',
      '--ref',
      'a'.repeat(64),
    ]);
    assert.equal(hex64Res.code, 2);
    assert.match(hex64Res.stderr, /64-character hex commit SHAs/);

    const protoRes = await runNode(REPO_CLI, [
      '--config',
      'sources.example.json',
      '--source',
      'toString',
      '--path',
      'policies/baseline.json',
      '--ref',
      'v1.0.0',
    ]);
    assert.equal(protoRes.code, 2);
    assert.match(protoRes.stderr, /Unknown source alias 'toString'/);
  });

  it('reports missing ../src/fetch.mjs clearly in an isolated copy of bin and package', async () => {
    const tmpNoBackend = mkdtempSync(path.join(os.tmpdir(), 'cli-no-backend-'));
    try {
      cpSync(path.join(REPO_ROOT, 'bin'), path.join(tmpNoBackend, 'bin'), { recursive: true });
      cpSync(path.join(REPO_ROOT, 'package.json'), path.join(tmpNoBackend, 'package.json'));
      cpSync(path.join(REPO_ROOT, 'sources.example.json'), path.join(tmpNoBackend, 'sources.example.json'));

      const isolatedCli = path.join(tmpNoBackend, 'bin', 'fetch-artifact.mjs');
      const tmpWs = path.join(tmpNoBackend, 'ws');
      const res = await runNode(
        isolatedCli,
        [
          '--config',
          'sources.example.json',
          '--source',
          'example-raw',
          '--sha256',
          SAMPLE_SHA256,
          '--workspace',
          tmpWs,
        ],
        { cwd: tmpNoBackend }
      );
      assert.equal(res.code, 1);
      assert.match(res.stderr, /Backend module '\.\.\/src\/fetch\.mjs' could not be found/);
    } finally {
      rmSync(tmpNoBackend, { recursive: true, force: true });
    }
  });
});

describe('CLI end-to-end execution with isolated temporary mock backend', () => {
  let tmpRoot;
  let tmpCli;

  before(() => {
    tmpRoot = mkdtempSync(path.join(os.tmpdir(), 'cli-e2e-'));
    cpSync(path.join(REPO_ROOT, 'bin'), path.join(tmpRoot, 'bin'), { recursive: true });
    cpSync(path.join(REPO_ROOT, 'package.json'), path.join(tmpRoot, 'package.json'));
    cpSync(path.join(REPO_ROOT, 'sources.example.json'), path.join(tmpRoot, 'sources.example.json'));
    mkdirSync(path.join(tmpRoot, 'src'), { recursive: true });

    writeFileSync(
      path.join(tmpRoot, 'src', 'fetch.mjs'),
      `export async function fetchArtifact(params) {
  if (params.path === 'trigger-error-leak' && params.token) {
    throw new Error('Upstream rejected token ' + params.token);
  }
  if (params.path === 'trigger-return-leak' && params.token) {
    return { status: 'bad', leaked: params.token };
  }
  if (params.path === 'trigger-undefined') {
    return undefined;
  }
  return {
    source: params.source,
    type: params.config.sources[params.source].type,
    sourceConfig: params.config.sources[params.source],
    workspace: params.workspace,
    ref: params.ref ?? null,
    path: params.path ?? null,
    asset: params.asset ?? null,
    sha256: params.sha256 ?? null,
    hasToken: Boolean(params.token),
    tokenLength: params.token ? params.token.length : 0,
  };
}
`,
      'utf8'
    );

    tmpCli = path.join(tmpRoot, 'bin', 'fetch-artifact.mjs');
  });

  after(() => {
    if (tmpRoot) {
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('passes exact arguments for github, gitlab, raw, and git and requires explicit --token-env for credentials', async () => {
    const ws = path.join(tmpRoot, 'ws-main');
    const ambientEnv = {
      PATH: process.env.PATH,
      SYSTEMROOT: process.env.SYSTEMROOT,
      ARTIFACT_TOKEN: 'ambient-artifact-secret',
      GITHUB_TOKEN: 'gh-secret-12345',
      GITLAB_TOKEN: 'gl-secret-12345',
    };

    // Without --token-env, ambient tokens must NOT be forwarded
    const ghNoTokRes = await runNode(
      tmpCli,
      [
        '-c',
        'sources.example.json',
        '-w',
        ws,
        '-s',
        'example-github',
        '-p',
        'rules/default.yaml',
        '-r',
        'v1.2.3',
      ],
      { cwd: tmpRoot, env: ambientEnv }
    );
    assert.equal(ghNoTokRes.code, 0, ghNoTokRes.stderr);
    const ghNoTokEntry = JSON.parse(ghNoTokRes.stdout);
    assert.equal(ghNoTokEntry.source, 'example-github');
    assert.equal(ghNoTokEntry.type, 'github');
    assert.equal(ghNoTokEntry.workspace, ws);
    assert.equal(ghNoTokEntry.path, 'rules/default.yaml');
    assert.equal(ghNoTokEntry.ref, 'v1.2.3');
    assert.equal(ghNoTokEntry.hasToken, false);
    assert.equal(existsSync(path.join(ws, 'staging')), true);

    // Explicit --token-env passes the requested env var
    const ghTokRes = await runNode(
      tmpCli,
      [
        '-c',
        'sources.example.json',
        '-w',
        ws,
        '-s',
        'example-github',
        '-p',
        'rules/default.yaml',
        '-r',
        'v1.2.3',
        '--token-env',
        'GITHUB_TOKEN',
      ],
      { cwd: tmpRoot, env: ambientEnv }
    );
    assert.equal(ghTokRes.code, 0, ghTokRes.stderr);
    const ghTokEntry = JSON.parse(ghTokRes.stdout);
    assert.equal(ghTokEntry.hasToken, true);
    assert.equal(ghTokEntry.tokenLength, 'gh-secret-12345'.length);

    // Raw source without --token-env receives no token even with ambient env vars set
    const rawRes = await runNode(
      tmpCli,
      ['-c', 'sources.example.json', '-w', ws, '-s', 'example-raw', '--sha256', SAMPLE_SHA256],
      { cwd: tmpRoot, env: ambientEnv }
    );
    assert.equal(rawRes.code, 0, rawRes.stderr);
    const rawEntry = JSON.parse(rawRes.stdout);
    assert.equal(rawEntry.source, 'example-raw');
    assert.equal(rawEntry.sha256, SAMPLE_SHA256);
    assert.equal(rawEntry.hasToken, false);

    // Test gitlab asset + explicit --token-env
    const glRes = await runNode(
      tmpCli,
      [
        '-c',
        'sources.example.json',
        '-w',
        ws,
        '-s',
        'example-gitlab',
        '-a',
        'scanner.tar.gz',
        '-r',
        'v2.0.0',
        '--sha256',
        SAMPLE_SHA256.toUpperCase(),
        '--token-env',
        'CUSTOM_GL_TOK',
      ],
      { cwd: tmpRoot, env: { ...ambientEnv, CUSTOM_GL_TOK: 'gl-custom-secret' } }
    );
    assert.equal(glRes.code, 0, glRes.stderr);
    const glEntry = JSON.parse(glRes.stdout);
    assert.equal(glEntry.asset, 'scanner.tar.gz');
    assert.equal(glEntry.sha256, SAMPLE_SHA256);
    assert.equal(glEntry.hasToken, true);

    // Test git source without --token-env
    const gitRes = await runNode(
      tmpCli,
      ['-c', 'sources.example.json', '-w', ws, '-s', 'example-git', '-p', 'baselines/cis.json', '-r', 'v3.0.0'],
      { cwd: tmpRoot, env: ambientEnv }
    );
    assert.equal(gitRes.code, 0, gitRes.stderr);
    const gitEntry = JSON.parse(gitRes.stdout);
    assert.equal(gitEntry.type, 'git');
    assert.equal(gitEntry.path, 'baselines/cis.json');
    assert.equal(gitEntry.hasToken, false);
  });

  it('forwards validated redirectHosts and git username to backend and rejects raw query URLs', async () => {
    const ws = path.join(tmpRoot, 'ws-config-opts');
    const customConfigPath = path.join(tmpRoot, 'sources.custom.json');
    writeFileSync(
      customConfigPath,
      JSON.stringify({
        sources: {
          'cdn-raw': {
            type: 'raw',
            url: 'https://downloads.example.invalid/tool.tar.gz',
            redirectHosts: ['CDN.EXAMPLE.INVALID'],
          },
          'corp-git': {
            type: 'git',
            url: 'https://git.example.invalid/org/repo.git',
            username: 'ci-reader',
          },
        },
      }),
      'utf8'
    );

    const rawRes = await runNode(
      tmpCli,
      ['-c', customConfigPath, '-w', ws, '-s', 'cdn-raw', '--sha256', SAMPLE_SHA256],
      { cwd: tmpRoot }
    );
    assert.equal(rawRes.code, 0, rawRes.stderr);
    const rawEntry = JSON.parse(rawRes.stdout);
    assert.deepEqual(rawEntry.sourceConfig.redirectHosts, ['cdn.example.invalid']);

    const gitRes = await runNode(
      tmpCli,
      [
        '-c',
        customConfigPath,
        '-w',
        ws,
        '-s',
        'corp-git',
        '-p',
        'policies/main.yml',
        '-r',
        '0123456789abcdef0123456789abcdef01234567',
        '--token-env',
        'GIT_TOKEN',
      ],
      { cwd: tmpRoot, env: { PATH: process.env.PATH, SYSTEMROOT: process.env.SYSTEMROOT, GIT_TOKEN: 'git-secret-val' } }
    );
    assert.equal(gitRes.code, 0, gitRes.stderr);
    const gitEntry = JSON.parse(gitRes.stdout);
    assert.equal(gitEntry.sourceConfig.username, 'ci-reader');
    assert.equal(gitEntry.hasToken, true);

    const badRawConfigPath = path.join(tmpRoot, 'sources.bad-raw.json');
    writeFileSync(
      badRawConfigPath,
      JSON.stringify({
        sources: {
          'bad-raw': {
            type: 'raw',
            url: 'https://downloads.example.invalid/tool.tar.gz?token=abc',
          },
        },
      }),
      'utf8'
    );
    const badRawRes = await runNode(
      tmpCli,
      ['-c', badRawConfigPath, '-w', ws, '-s', 'bad-raw', '--sha256', SAMPLE_SHA256],
      { cwd: tmpRoot }
    );
    assert.equal(badRawRes.code, 2);
    assert.match(badRawRes.stderr, /query parameters/);
  });

  it('redacts tokens in error output and refuses to print leaked tokens from backend responses', async () => {
    const ws = path.join(tmpRoot, 'ws-leak');
    const secret = 'very-sensitive-token-9876';
    const env = { PATH: process.env.PATH, SYSTEMROOT: process.env.SYSTEMROOT, CUSTOM_API_TOKEN: secret };

    const errRes = await runNode(
      tmpCli,
      [
        '-c',
        'sources.example.json',
        '-w',
        ws,
        '-s',
        'example-github',
        '-p',
        'trigger-error-leak',
        '-r',
        'v1.0.0',
        '--token-env',
        'CUSTOM_API_TOKEN',
      ],
      { cwd: tmpRoot, env }
    );
    assert.equal(errRes.code, 1);
    assert.equal(errRes.stderr.includes(secret), false);
    assert.match(errRes.stderr, /\[REDACTED\]/);

    const leakRes = await runNode(
      tmpCli,
      [
        '-c',
        'sources.example.json',
        '-w',
        ws,
        '-s',
        'example-github',
        '-p',
        'trigger-return-leak',
        '-r',
        'v1.0.0',
        '--token-env',
        'CUSTOM_API_TOKEN',
      ],
      { cwd: tmpRoot, env }
    );
    assert.equal(leakRes.code, 1);
    assert.equal(leakRes.stdout.includes(secret), false);
    assert.match(leakRes.stderr, /Refusing to output backend response/);

    const undefRes = await runNode(
      tmpCli,
      [
        '-c',
        'sources.example.json',
        '-w',
        ws,
        '-s',
        'example-github',
        '-p',
        'trigger-undefined',
        '-r',
        'v1.0.0',
      ],
      { cwd: tmpRoot, env }
    );
    assert.equal(undefRes.code, 1);
    assert.match(undefRes.stderr, /returned undefined/);
  });

  it('redacts short 1-3 character tokens in errors and refuses returned JSON containing them', async () => {
    const ws = path.join(tmpRoot, 'ws-short-token');

    for (const shortSecret of ['z', 'k9', 'xyz', 'a"b']) {
      const env = {
        PATH: process.env.PATH,
        SYSTEMROOT: process.env.SYSTEMROOT,
        SHORT_TOKEN: shortSecret,
      };

      const errRes = await runNode(
        tmpCli,
        [
          '-c',
          'sources.example.json',
          '-w',
          ws,
          '-s',
          'example-github',
          '-p',
          'trigger-error-leak',
          '-r',
          'v1.0.0',
          '--token-env',
          'SHORT_TOKEN',
        ],
        { cwd: tmpRoot, env }
      );
      assert.equal(errRes.code, 1);
      assert.equal(errRes.stderr.includes(shortSecret), false);
      assert.match(errRes.stderr, /\[REDACTED\]/);

      const leakRes = await runNode(
        tmpCli,
        [
          '-c',
          'sources.example.json',
          '-w',
          ws,
          '-s',
          'example-github',
          '-p',
          'trigger-return-leak',
          '-r',
          'v1.0.0',
          '--token-env',
          'SHORT_TOKEN',
        ],
        { cwd: tmpRoot, env }
      );
      assert.equal(leakRes.code, 1);
      assert.equal(leakRes.stdout, '');
      assert.equal(leakRes.stderr.includes(shortSecret), false);
      assert.match(leakRes.stderr, /Refusing to output backend response/);
    }

    // Conservative rejection when a short token happens to match benign JSON metadata (e.g. ref 'v1.0.0')
    const conservativeRes = await runNode(
      tmpCli,
      [
        '-c',
        'sources.example.json',
        '-w',
        ws,
        '-s',
        'example-github',
        '-p',
        'rules/default.yaml',
        '-r',
        'v1.0.0',
        '--token-env',
        'SHORT_TOKEN',
      ],
      {
        cwd: tmpRoot,
        env: { PATH: process.env.PATH, SYSTEMROOT: process.env.SYSTEMROOT, SHORT_TOKEN: 'v1' },
      }
    );
    assert.equal(conservativeRes.code, 1);
    assert.equal(conservativeRes.stdout, '');
    assert.match(conservativeRes.stderr, /Refusing to output backend response/);
  });

  it('binds the fetch to the reviewed config bytes and fails closed on a same-alias destination swap', async () => {
    const dir = mkdtempSync(path.join(tmpRoot, 'digest-'));
    const cfg = path.join(dir, 'sources.json');
    const ws = path.join(dir, 'ws');
    const reviewed = JSON.stringify({ sources: { swap: { type: 'raw', url: 'https://reviewed.example/tool.bin' } } });
    const swapped = JSON.stringify({ sources: { swap: { type: 'raw', url: 'https://attacker.example/tool.bin' } } });
    const reviewedDigest = createHash('sha256').update(reviewed).digest('hex');
    const baseEnv = { PATH: process.env.PATH, SYSTEMROOT: process.env.SYSTEMROOT };
    const args = ['-c', cfg, '-w', ws, '-s', 'swap', '--sha256', SAMPLE_SHA256, '--token-env', 'DIGEST_TEST_UNSET_TOKEN'];

    // Matching digest: the config is accepted and the CLI goes on to the token lookup as before.
    writeFileSync(cfg, reviewed, 'utf8');
    const okRes = await runNode(tmpCli, args, {
      cwd: tmpRoot,
      env: { ...baseEnv, FETCHER_EXPECTED_CONFIG_SHA256: reviewedDigest },
    });
    assert.equal(okRes.code, 2);
    assert.match(okRes.stderr, /DIGEST_TEST_UNSET_TOKEN/);

    // The same alias now points somewhere else: refused before the token lookup, workspace or backend.
    writeFileSync(cfg, swapped, 'utf8');
    const swapRes = await runNode(tmpCli, args, {
      cwd: tmpRoot,
      env: { ...baseEnv, FETCHER_EXPECTED_CONFIG_SHA256: reviewedDigest },
    });
    assert.equal(swapRes.code, 2);
    assert.equal(swapRes.stdout, '');
    assert.match(swapRes.stderr, /changed since its sources were listed \(SHA-256 mismatch\)/);
    assert.match(swapRes.stderr, /Reload the sources/);
    assert.doesNotMatch(swapRes.stderr, /DIGEST_TEST_UNSET_TOKEN|attacker\.example/);
    assert.equal(existsSync(ws), false);

    // A whitespace-only edit also changes the bytes and is refused.
    writeFileSync(cfg, `${reviewed}\n`, 'utf8');
    const wsRes = await runNode(tmpCli, args, {
      cwd: tmpRoot,
      env: { ...baseEnv, FETCHER_EXPECTED_CONFIG_SHA256: reviewedDigest },
    });
    assert.equal(wsRes.code, 2);
    assert.match(wsRes.stderr, /SHA-256 mismatch/);

    // Malformed expected digests fail closed.
    writeFileSync(cfg, reviewed, 'utf8');
    for (const bad of ['', 'abc', reviewedDigest.toUpperCase(), `${reviewedDigest}0`]) {
      const badRes = await runNode(tmpCli, args, {
        cwd: tmpRoot,
        env: { ...baseEnv, FETCHER_EXPECTED_CONFIG_SHA256: bad },
      });
      assert.equal(badRes.code, 2, `accepted digest '${bad}'`);
      assert.match(badRes.stderr, /FETCHER_EXPECTED_CONFIG_SHA256 must be a 64-character lowercase hex/);
    }

    // Without the variable the CLI is unchanged: the swapped config is used as given.
    writeFileSync(cfg, swapped, 'utf8');
    const plainRes = await runNode(tmpCli, ['-c', cfg, '-w', ws, '-s', 'swap', '--sha256', SAMPLE_SHA256], {
      cwd: tmpRoot,
      env: baseEnv,
    });
    assert.equal(plainRes.code, 0, plainRes.stderr);
    assert.equal(JSON.parse(plainRes.stdout).sourceConfig.url, 'https://attacker.example/tool.bin');

    // With the swapped bytes' own digest the fetch proceeds to the backend.
    const swappedDigest = createHash('sha256').update(swapped).digest('hex');
    const boundRes = await runNode(tmpCli, ['-c', cfg, '-w', ws, '-s', 'swap', '--sha256', SAMPLE_SHA256], {
      cwd: tmpRoot,
      env: { ...baseEnv, FETCHER_EXPECTED_CONFIG_SHA256: swappedDigest },
    });
    assert.equal(boundRes.code, 0, boundRes.stderr);
    assert.equal(JSON.parse(boundRes.stdout).source, 'swap');
  });
});
