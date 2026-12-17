import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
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

describe('CLI lazy backend loading against repository (no src/fetch.mjs stub)', () => {
  it('prints help and exits 0 without backend present', async () => {
    const res = await runNode(REPO_CLI, ['--help']);
    assert.equal(res.code, 0);
    assert.match(res.stdout, /Usage:/);
    assert.match(res.stdout, /fetch-artifact/);
    assert.equal(res.stderr, '');
  });

  it('prints version and exits 0 without backend present', async () => {
    const res = await runNode(REPO_CLI, ['-v']);
    assert.equal(res.code, 0);
    assert.match(res.stdout, /^fetch-artifact v\d+\.\d+\.\d+/);
    assert.equal(res.stderr, '');
  });

  it('fails validation before attempting to import ../src/fetch.mjs', async () => {
    const res = await runNode(REPO_CLI, ['--config', 'sources.example.json', '--source', 'example-raw']);
    assert.equal(res.code, 2);
    assert.match(res.stderr, /Missing required '--sha256/);
  });

  it('reports missing ../src/fetch.mjs clearly when request is valid', async () => {
    const tmpWs = mkdtempSync(path.join(os.tmpdir(), 'cli-no-backend-'));
    try {
      const res = await runNode(REPO_CLI, [
        '--config',
        'sources.example.json',
        '--source',
        'example-raw',
        '--sha256',
        SAMPLE_SHA256,
        '--workspace',
        tmpWs,
      ]);
      assert.equal(res.code, 1);
      assert.match(res.stderr, /Backend module '\.\.\/src\/fetch\.mjs' could not be found/);
    } finally {
      rmSync(tmpWs, { recursive: true, force: true });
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

  it('passes exact arguments for github, gitlab, raw, and git and prepares workspace/staging', async () => {
    const ws = path.join(tmpRoot, 'ws-main');
    const cleanEnv = { PATH: process.env.PATH, SYSTEMROOT: process.env.SYSTEMROOT, GITHUB_TOKEN: 'gh-secret-12345' };

    const ghRes = await runNode(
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
      { cwd: tmpRoot, env: cleanEnv }
    );
    assert.equal(ghRes.code, 0, ghRes.stderr);
    const ghEntry = JSON.parse(ghRes.stdout);
    assert.equal(ghEntry.source, 'example-github');
    assert.equal(ghEntry.type, 'github');
    assert.equal(ghEntry.workspace, ws);
    assert.equal(ghEntry.path, 'rules/default.yaml');
    assert.equal(ghEntry.ref, 'v1.2.3');
    assert.equal(ghEntry.hasToken, true);
    assert.equal(existsSync(path.join(ws, 'staging')), true);

    // Ensure GITHUB_TOKEN does not leak to raw source
    const rawRes = await runNode(
      tmpCli,
      ['-c', 'sources.example.json', '-w', ws, '-s', 'example-raw', '--sha256', SAMPLE_SHA256],
      { cwd: tmpRoot, env: cleanEnv }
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
      { cwd: tmpRoot, env: { ...cleanEnv, CUSTOM_GL_TOK: 'gl-custom-secret' } }
    );
    assert.equal(glRes.code, 0, glRes.stderr);
    const glEntry = JSON.parse(glRes.stdout);
    assert.equal(glEntry.asset, 'scanner.tar.gz');
    assert.equal(glEntry.sha256, SAMPLE_SHA256);
    assert.equal(glEntry.hasToken, true);

    // Test git source
    const gitRes = await runNode(
      tmpCli,
      ['-c', 'sources.example.json', '-w', ws, '-s', 'example-git', '-p', 'baselines/cis.json', '-r', 'v3.0.0'],
      { cwd: tmpRoot, env: cleanEnv }
    );
    assert.equal(gitRes.code, 0, gitRes.stderr);
    const gitEntry = JSON.parse(gitRes.stdout);
    assert.equal(gitEntry.type, 'git');
    assert.equal(gitEntry.path, 'baselines/cis.json');
    assert.equal(gitEntry.hasToken, false);
  });

  it('redacts tokens in error output and refuses to print leaked tokens from backend responses', async () => {
    const ws = path.join(tmpRoot, 'ws-leak');
    const secret = 'very-sensitive-token-9876';
    const env = { PATH: process.env.PATH, SYSTEMROOT: process.env.SYSTEMROOT, GITHUB_TOKEN: secret };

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
});
