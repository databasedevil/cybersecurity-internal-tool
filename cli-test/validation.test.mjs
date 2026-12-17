import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  CliError,
  parseCliArgs,
  redactSecret,
  resolveTokenFromEnv,
  validateConfig,
  validateSourceRequest,
} from '../bin/cli-validation.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const EXAMPLE_CONFIG = JSON.parse(
  readFileSync(path.join(REPO_ROOT, 'sources.example.json'), 'utf8')
);
const SAMPLE_SHA256 = 'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855';
const SAMPLE_COMMIT_SHA = '0123456789abcdef0123456789abcdef01234567';
const SAMPLE_64_HEX_REF = 'a'.repeat(64);

describe('parseCliArgs', () => {
  it('parses help and version flags without requiring other options', () => {
    assert.deepEqual(parseCliArgs(['--help']), { help: true, version: false });
    assert.deepEqual(parseCliArgs(['-h']), { help: true, version: false });
    assert.deepEqual(parseCliArgs(['--version']), { help: false, version: true });
    assert.deepEqual(parseCliArgs(['-v']), { help: false, version: true });
  });

  it('parses valid required and optional flags', () => {
    const parsed = parseCliArgs([
      '-c',
      'sources.example.json',
      '-s',
      'example-github',
      '-w',
      './ws',
      '-r',
      'v1.0.0',
      '-p',
      'rules/base.yaml',
      '--sha256',
      SAMPLE_SHA256,
      '--token-env',
      'MY_CUSTOM_TOKEN',
    ]);
    assert.deepEqual(parsed, {
      help: false,
      version: false,
      configPath: 'sources.example.json',
      workspacePath: './ws',
      source: 'example-github',
      ref: 'v1.0.0',
      path: 'rules/base.yaml',
      asset: undefined,
      sha256: SAMPLE_SHA256,
      tokenEnv: 'MY_CUSTOM_TOKEN',
    });
  });

  it('rejects unknown flags, --token, positional args, duplicates, and empty values', () => {
    assert.throws(() => parseCliArgs(['--bogus']), CliError);
    assert.throws(
      () => parseCliArgs(['--config', 'a.json', '--source', 's', '--token', 'secret']),
      (err) => err instanceof CliError && /--token-env/.test(err.message)
    );
    assert.throws(() => parseCliArgs(['--config', 'a.json', '--source', 's', 'extra-arg']), CliError);
    assert.throws(
      () => parseCliArgs(['--config', 'a.json', '--source', 's1', '--source', 's2']),
      (err) => err instanceof CliError && /more than once/i.test(err.message)
    );
    assert.throws(
      () => parseCliArgs(['--config', 'a.json', '--source', '   ']),
      (err) => err instanceof CliError && /non-empty value/i.test(err.message)
    );
    assert.throws(
      () => parseCliArgs(['--config', 'a.json', '--source', 's', '--token-env', '123BAD']),
      CliError
    );
  });

  it('requires --config and --source', () => {
    assert.throws(() => parseCliArgs(['--source', 's']), /--config/);
    assert.throws(() => parseCliArgs(['--config', 'a.json']), /--source/);
  });
});

describe('validateConfig', () => {
  it('accepts the inert sources.example.json file', () => {
    const validated = validateConfig(EXAMPLE_CONFIG);
    assert.deepEqual(Object.keys(validated.sources), [
      'example-github',
      'example-gitlab',
      'example-raw',
      'example-git',
    ]);
  });

  it('rejects malformed config shapes, non-HTTPS URLs, credentials, and secret keys', () => {
    assert.throws(() => validateConfig(null), CliError);
    assert.throws(() => validateConfig({ sources: {}, extra: true }), CliError);
    assert.throws(() => validateConfig({ sources: {} }), CliError);
    assert.throws(
      () => validateConfig({ sources: { '../bad': { type: 'raw', url: 'https://example.invalid/a' } } }),
      CliError
    );
    assert.throws(
      () => validateConfig({ sources: { bad: { type: 'svn', url: 'https://example.invalid/a' } } }),
      CliError
    );
    assert.throws(
      () => validateConfig({ sources: { bad: { type: 'raw', url: 'http://example.invalid/a' } } }),
      /https:\/\//
    );
    assert.throws(
      () =>
        validateConfig({
          sources: { bad: { type: 'raw', url: 'https://user:pass@example.invalid/file.tar.gz' } },
        }),
      /credentials/i
    );
    assert.throws(
      () =>
        validateConfig({
          sources: {
            bad: {
              type: 'github',
              url: 'https://github.com/example-org/repo',
              token: 'ghp_12345',
            },
          },
        }),
      /environment variables/i
    );
    assert.throws(
      () =>
        validateConfig({
          sources: { bad: { type: 'github', url: 'https://github.com/example-org/repo.git' } },
        }),
      /without '\.git'/
    );
    assert.throws(
      () =>
        validateConfig({
          sources: { bad: { type: 'gitlab', url: 'https://gitlab.com/example-org/repo/-/releases' } },
        }),
      /web repository root/
    );
    assert.throws(
      () =>
        validateConfig({
          sources: { bad: { type: 'raw', url: 'https://example.invalid/dir/' } },
        }),
      /exact HTTPS file/
    );
    assert.throws(
      () =>
        validateConfig({
          sources: { bad: { type: 'raw', url: 'https://example.invalid/file.tar.gz?sig=abc' } },
        }),
      /query parameters/
    );
    assert.throws(
      () =>
        validateConfig({
          sources: { bad: { type: 'raw', url: 'https://example.invalid/file.tar.gz?' } },
        }),
      /query parameters/
    );
    assert.throws(
      () =>
        validateConfig({
          sources: { bad: { type: 'raw', url: 'https://example.invalid/file.tar.gz#' } },
        }),
      /fragment/
    );
    assert.throws(
      () =>
        validateConfig({
          sources: { bad: { type: 'github', url: 'https://github.com/example-org/repo/extra' } },
        }),
      /owner and repository/
    );
    assert.throws(
      () =>
        validateConfig({
          sources: { bad: { type: 'raw', url: `https://example.invalid/${'a'.repeat(2040)}` } },
        }),
      /<= 2048/
    );

    const malformedUrl = 'not-a-valid-url-with-secret-value';
    assert.throws(
      () =>
        validateConfig({
          sources: { bad: { type: 'raw', url: malformedUrl } },
        }),
      (err) =>
        err instanceof CliError &&
        /malformed URL/i.test(err.message) &&
        !err.message.includes(malformedUrl)
    );
  });

  it('supports redirectHosts and optional git username without weakening secret checks', () => {
    const validated = validateConfig({
      sources: {
        nestedGl: {
          type: 'gitlab',
          url: 'https://git.corp.invalid/grp/sub/proj',
          redirectHosts: ['CDN.EXAMPLE.INVALID'],
        },
        cdnRaw: {
          type: 'raw',
          url: 'https://files.example.invalid/tool.tar.gz',
          redirectHosts: ['objects.example.invalid', 'mirror.example.invalid'],
        },
        privGit: {
          type: 'git',
          url: 'https://git.example.invalid/org/repo.git',
          username: 'oauth2-bot_1',
        },
      },
    });

    assert.deepEqual(validated.sources.nestedGl.redirectHosts, ['cdn.example.invalid']);
    assert.deepEqual(validated.sources.cdnRaw.redirectHosts, [
      'objects.example.invalid',
      'mirror.example.invalid',
    ]);
    assert.equal(validated.sources.privGit.username, 'oauth2-bot_1');
    assert.equal('username' in validated.sources.cdnRaw, false);
    assert.equal('redirectHosts' in validated.sources.privGit, false);

    // Invalid redirectHosts
    for (const badHosts of [
      'cdn.example.invalid',
      ['https://cdn.example.invalid'],
      ['cdn.example.invalid:8443'],
      ['cdn.example.invalid/path'],
      ['*.example.invalid'],
      [''],
      ['.bad.invalid'],
      ['bad..invalid'],
      [123],
    ]) {
      assert.throws(
        () =>
          validateConfig({
            sources: {
              s: { type: 'raw', url: 'https://files.example.invalid/a', redirectHosts: badHosts },
            },
          }),
        CliError
      );
    }

    // Username restrictions & secret checks remain strict
    for (const badUser of ['', 'bad user', 'user:pass', 'user@host', 'a'.repeat(65), 42]) {
      assert.throws(
        () =>
          validateConfig({
            sources: {
              s: { type: 'git', url: 'https://git.example.invalid/org/repo.git', username: badUser },
            },
          }),
        CliError
      );
    }
    for (const nonGitType of ['github', 'gitlab', 'raw']) {
      const url =
        nonGitType === 'raw'
          ? 'https://files.example.invalid/a'
          : `https://${nonGitType}.example.invalid/org/repo`;
      assert.throws(
        () =>
          validateConfig({
            sources: {
              s: { type: nonGitType, url, username: 'alice' },
            },
          }),
        /only supports 'username' when type is 'git'/
      );
    }
    assert.throws(
      () =>
        validateConfig({
          sources: {
            s: {
              type: 'git',
              url: 'https://git.example.invalid/org/repo.git',
              username: 'alice',
              password: 'secret',
            },
          },
        }),
      /environment variables/i
    );
    assert.throws(
      () =>
        validateConfig({
          sources: {
            s: {
              type: 'git',
              url: 'https://alice@git.example.invalid/org/repo.git',
            },
          },
        }),
      /credentials/i
    );
  });
});

describe('validateSourceRequest', () => {
  const gh = EXAMPLE_CONFIG.sources['example-github'];
  const gl = EXAMPLE_CONFIG.sources['example-gitlab'];
  const raw = EXAMPLE_CONFIG.sources['example-raw'];
  const git = EXAMPLE_CONFIG.sources['example-git'];

  it('validates github and gitlab path+ref and asset+ref+sha256 modes', () => {
    assert.deepEqual(
      validateSourceRequest({
        source: 'example-github',
        sourceConfig: gh,
        path: 'rules/sigma.yml',
        ref: SAMPLE_COMMIT_SHA,
      }),
      { ref: SAMPLE_COMMIT_SHA, path: 'rules/sigma.yml', asset: undefined, sha256: undefined }
    );

    assert.deepEqual(
      validateSourceRequest({
        source: 'example-gitlab',
        sourceConfig: gl,
        asset: 'bundle-v1.0.0.tar.gz',
        ref: 'v1.0.0',
        sha256: SAMPLE_SHA256,
      }),
      {
        ref: 'v1.0.0',
        path: undefined,
        asset: 'bundle-v1.0.0.tar.gz',
        sha256: SAMPLE_SHA256.toLowerCase(),
      }
    );
  });

  it('rejects invalid github/gitlab combinations, traversal paths, and disallowed refs', () => {
    assert.throws(
      () => validateSourceRequest({ source: 'example-github', sourceConfig: gh, ref: 'v1.0.0' }),
      CliError
    );
    assert.throws(
      () =>
        validateSourceRequest({
          source: 'example-github',
          sourceConfig: gh,
          path: 'a.txt',
          asset: 'a.tgz',
          ref: 'v1.0.0',
          sha256: SAMPLE_SHA256,
        }),
      /mutually exclusive/
    );
    assert.throws(
      () =>
        validateSourceRequest({
          source: 'example-github',
          sourceConfig: gh,
          asset: 'a.tgz',
          ref: 'v1.0.0',
        }),
      /--sha256/
    );
    assert.throws(
      () =>
        validateSourceRequest({
          source: 'example-github',
          sourceConfig: gh,
          asset: 'a.tgz',
          ref: SAMPLE_COMMIT_SHA,
          sha256: SAMPLE_SHA256,
        }),
      /release tag/
    );
    assert.throws(
      () =>
        validateSourceRequest({
          source: 'example-github',
          sourceConfig: gh,
          path: 'a.txt',
          ref: '0123456',
        }),
      /abbreviated commit SHA/
    );
    assert.throws(
      () =>
        validateSourceRequest({
          source: 'example-github',
          sourceConfig: gh,
          path: 'a.txt',
          ref: SAMPLE_64_HEX_REF,
        }),
      /64-character hex commit SHAs are not supported/
    );
    assert.throws(
      () =>
        validateSourceRequest({
          source: 'example-gitlab',
          sourceConfig: gl,
          asset: 'a.tgz',
          ref: SAMPLE_64_HEX_REF,
          sha256: SAMPLE_SHA256,
        }),
      /64-character hex commit SHAs are not supported/
    );
    assert.throws(
      () =>
        validateSourceRequest({
          source: 'example-github',
          sourceConfig: gh,
          path: 'a.txt',
          ref: 'refs/heads/main',
        }),
      /refs/
    );
    assert.throws(
      () =>
        validateSourceRequest({
          source: 'example-gitlab',
          sourceConfig: gl,
          path: 'a.txt',
          ref: 'refs/tags/v1.0.0',
        }),
      /refs/
    );
    assert.throws(
      () =>
        validateSourceRequest({
          source: 'example-github',
          sourceConfig: gh,
          path: '../etc/passwd',
          ref: 'v1.0.0',
        }),
      /traversal/
    );
    for (const badPath of ['a/.GIT/x', '.git/config', 'C:/x', ':(glob)x', 'a*']) {
      assert.throws(
        () =>
          validateSourceRequest({
            source: 'example-github',
            sourceConfig: gh,
            path: badPath,
            ref: 'v1.0.0',
          }),
        CliError
      );
    }
    assert.throws(
      () =>
        validateSourceRequest({
          source: 'example-gitlab',
          sourceConfig: gl,
          asset: 'sub/dir.tar.gz',
          ref: 'v1.0.0',
          sha256: SAMPLE_SHA256,
        }),
      /plain asset filename/
    );
  });

  it('validates raw and git source rules strictly and aligns git refs with src/validate.mjs', () => {
    assert.deepEqual(
      validateSourceRequest({
        source: 'example-raw',
        sourceConfig: raw,
        sha256: SAMPLE_SHA256,
      }),
      { ref: undefined, path: undefined, asset: undefined, sha256: SAMPLE_SHA256.toLowerCase() }
    );
    assert.throws(
      () => validateSourceRequest({ source: 'example-raw', sourceConfig: raw }),
      /--sha256/
    );
    assert.throws(
      () =>
        validateSourceRequest({
          source: 'example-raw',
          sourceConfig: raw,
          ref: 'v1.0.0',
          sha256: SAMPLE_SHA256,
        }),
      /--ref/
    );
    assert.throws(
      () =>
        validateSourceRequest({
          source: 'example-raw',
          sourceConfig: raw,
          sha256: `sha256:${SAMPLE_SHA256}`,
        }),
      /64 hexadecimal/
    );

    assert.deepEqual(
      validateSourceRequest({
        source: 'example-git',
        sourceConfig: git,
        path: 'policies/main.json',
        ref: 'v2.0.0',
      }),
      { ref: 'v2.0.0', path: 'policies/main.json', asset: undefined, sha256: undefined }
    );
    assert.deepEqual(
      validateSourceRequest({
        source: 'example-git',
        sourceConfig: git,
        path: 'policies/main.json',
        ref: SAMPLE_COMMIT_SHA,
      }),
      { ref: SAMPLE_COMMIT_SHA, path: 'policies/main.json', asset: undefined, sha256: undefined }
    );
    assert.throws(
      () => validateSourceRequest({ source: 'example-git', sourceConfig: git, ref: 'v2.0.0' }),
      /--path/
    );
    for (const badGitRef of [
      'HEAD',
      'refs/heads/main',
      'refs/tags/v2.0.0',
      '0123456',
      'abcd',
      SAMPLE_64_HEX_REF,
      'v1.',
      '.hidden',
      'a/.hidden',
      'v1.lock',
      'a.lock/b',
    ]) {
      assert.throws(
        () =>
          validateSourceRequest({
            source: 'example-git',
            sourceConfig: git,
            path: 'policies/main.json',
            ref: badGitRef,
          }),
        CliError,
        `expected git ref '${badGitRef}' to be rejected`
      );
    }
  });
});

describe('resolveTokenFromEnv & redactSecret', () => {
  it('ignores ambient environment variables unless --token-env is explicitly provided', () => {
    const env = {
      ARTIFACT_TOKEN: 'generic-secret',
      GITHUB_TOKEN: 'gh-secret',
      GH_TOKEN: 'gh-short-secret',
      GITLAB_TOKEN: 'gl-secret',
      GL_TOKEN: 'gl-short-secret',
    };
    assert.equal(resolveTokenFromEnv({ env }), undefined);
    assert.equal(resolveTokenFromEnv({ tokenEnv: undefined, env }), undefined);
  });

  it('resolves and validates explicit --token-env only, including short tokens', () => {
    const env = {
      ARTIFACT_TOKEN: 'generic-secret',
      GITHUB_TOKEN: 'gh-secret',
      CUSTOM: '  c-secret  ',
      SHORT_ONE: 'z',
      SHORT_THREE: '  xyz  ',
    };
    assert.equal(resolveTokenFromEnv({ tokenEnv: 'CUSTOM', env }), 'c-secret');
    assert.equal(resolveTokenFromEnv({ tokenEnv: 'GITHUB_TOKEN', env }), 'gh-secret');
    assert.equal(resolveTokenFromEnv({ tokenEnv: 'SHORT_ONE', env }), 'z');
    assert.equal(resolveTokenFromEnv({ tokenEnv: 'SHORT_THREE', env }), 'xyz');
    assert.throws(
      () => resolveTokenFromEnv({ tokenEnv: 'MISSING_VAR', env }),
      /unset or empty/
    );
    assert.throws(
      () => resolveTokenFromEnv({ tokenEnv: '123BAD', env }),
      /Invalid environment variable name/
    );
  });

  it('redacts every non-empty secret occurrence from text, including 1-3 character tokens', () => {
    assert.equal(redactSecret('HTTP 401 with token super-secret-val', 'super-secret-val'), 'HTTP 401 with token [REDACTED]');
    assert.equal(redactSecret('token z failed (z)', 'z'), 'token [REDACTED] failed ([REDACTED])');
    assert.equal(redactSecret('token ab rejected: ab', 'ab'), 'token [REDACTED] rejected: [REDACTED]');
    assert.equal(redactSecret('token xyz rejected', 'xyz'), 'token [REDACTED] rejected');
    assert.equal(redactSecret('unchanged diagnostics', ''), 'unchanged diagnostics');
    assert.equal(redactSecret('unchanged diagnostics', undefined), 'unchanged diagnostics');
  });
});
