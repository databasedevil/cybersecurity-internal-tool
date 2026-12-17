// Generic Git-over-HTTPS: shallow fetch into an isolated bare repo, read one blob, never check out.
import { spawn } from 'node:child_process';
import { lstat, mkdir, readdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { streamToFile } from '../http.mjs';
import { fail, redactSecrets, SHA1_HEX } from '../util.mjs';

const ENV_PASSTHROUGH = ['PATH', 'Path', 'SystemRoot', 'SYSTEMROOT', 'windir', 'TEMP', 'TMP', 'HTTPS_PROXY', 'https_proxy', 'NO_PROXY', 'no_proxy'];

/**
 * Default git runner: no shell, minimal environment, optional streamed stdout.
 * @returns {Promise<{code:number|null, stdout:Buffer, stderr:string}>}
 */
export function defaultRunGit(args, { env, signal, onStdout, maxStdout = 1 << 20 }) {
  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawn('git', args, { env, shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'], signal });
    } catch (err) {
      reject(err);
      return;
    }
    const out = [];
    let outLen = 0;
    let err = '';
    let settled = false;
    const finish = (fn) => {
      if (!settled) {
        settled = true;
        fn();
      }
    };
    child.stdout.on('data', (c) => {
      if (onStdout) {
        onStdout(c);
        return;
      }
      outLen += c.length;
      if (outLen > maxStdout) {
        child.kill();
        finish(() => reject(Object.assign(new Error('git output too large'), { code: 'TOO_LARGE' })));
        return;
      }
      out.push(c);
    });
    child.stderr.on('data', (c) => {
      if (err.length < 16384) err += c.toString('utf8');
    });
    child.on('error', (e) => finish(() => reject(e)));
    child.on('close', (code) => finish(() => resolve({ code, stdout: Buffer.concat(out), stderr: err })));
  });
}

/** Hardened config applied to every git invocation (command-line config wins over files). */
function hardenedArgs(hooksDir) {
  const cfg = {
    'protocol.allow': 'never',
    'protocol.https.allow': 'always',
    'protocol.version': '2',
    'http.followRedirects': 'false',
    'http.sslVerify': 'true',
    'credential.helper': '',
    'core.askPass': '',
    'core.hooksPath': hooksDir,
    'core.fsmonitor': 'false',
    'core.symlinks': 'false',
    'core.protectNTFS': 'true',
    'transfer.fsckObjects': 'true',
    'fetch.fsckObjects': 'true',
    'fetch.recurseSubmodules': 'false',
    'submodule.recurse': 'false',
    'gc.auto': '0',
    'maintenance.auto': 'false',
    'safe.bareRepository': 'all',
  };
  return Object.entries(cfg).flatMap(([k, v]) => ['-c', `${k}=${v}`]);
}

async function dirSize(dir) {
  let total = 0;
  const stack = [dir];
  while (stack.length) {
    const d = stack.pop();
    let entries;
    try {
      entries = await readdir(d, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      const p = join(d, e.name);
      if (e.isDirectory()) stack.push(p);
      else {
        try {
          total += (await lstat(p)).size;
        } catch {
          /* file vanished */
        }
      }
    }
  }
  return total;
}

export async function gitFile({ source, ref, path, token, ctx, limits, tmpFile, workDir, runGit = defaultRunGit }) {
  const repoUrl = source.url.href;
  const gitDir = join(workDir, 'repo.git');
  const hooksDir = join(workDir, 'no-hooks');
  const homeDir = join(workDir, 'home');
  await mkdir(hooksDir);
  await mkdir(homeDir);
  // Empty global config file (os.devNull is not accepted by Git for Windows here).
  const emptyConfig = join(homeDir, 'gitconfig');
  await writeFile(emptyConfig, '', { flag: 'wx', mode: 0o600 });
  const secrets = token ? [token] : [];

  const env = { HOME: homeDir, USERPROFILE: homeDir, XDG_CONFIG_HOME: homeDir };
  for (const k of ENV_PASSTHROUGH) if (process.env[k] !== undefined) env[k] = process.env[k];
  Object.assign(env, {
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: emptyConfig,
    GIT_TERMINAL_PROMPT: '0',
    GCM_INTERACTIVE: 'never',
    GIT_ALLOW_PROTOCOL: 'https',
    GIT_PROTOCOL_FROM_USER: '0',
    GIT_LITERAL_PATHSPECS: '1',
    GIT_NO_REPLACE_OBJECTS: '1',
    GIT_NO_LAZY_FETCH: '1',
    GIT_OPTIONAL_LOCKS: '0',
    LC_ALL: 'C',
  });
  if (token) {
    // Scoped to the exact repository URL and passed via environment, never argv.
    const user = source.username ?? 'x-access-token';
    env.GIT_CONFIG_COUNT = '1';
    env.GIT_CONFIG_KEY_0 = `http.${repoUrl}.extraHeader`;
    env.GIT_CONFIG_VALUE_0 = `Authorization: Basic ${Buffer.from(`${user}:${token}`).toString('base64')}`;
    secrets.push(Buffer.from(`${user}:${token}`).toString('base64'));
  }

  const base = hardenedArgs(hooksDir);
  const git = async (args, opts = {}) => {
    const r = await runGit([...base, ...args], { env, signal: opts.signal ?? ctx.signal, ...opts });
    if (r.code !== 0) {
      const msg = redactSecrets(r.stderr.trim().split('\n').slice(-3).join(' | '), secrets).slice(0, 500);
      fail(opts.errorCode ?? 'GIT_ERROR', `git ${args[0] === '--git-dir' ? args[2] : args[0]} failed: ${msg}`);
    }
    return r;
  };

  await git(['init', '--bare', '--template=', '--quiet', '--', gitDir]);

  const target = ref.kind === 'sha' ? ref.value : `refs/tags/${ref.value}`;
  const refspec = `+${target}:refs/fetched/target`;
  const watchdog = new AbortController();
  const onAbort = () => watchdog.abort();
  ctx.signal.addEventListener('abort', onAbort, { once: true });
  let tooBig = false;
  const timer = setInterval(async () => {
    if ((await dirSize(gitDir)) > limits.maxRepoBytes) {
      tooBig = true;
      watchdog.abort();
    }
  }, 250);
  try {
    await git(
      ['--git-dir', gitDir, 'fetch', '--depth=1', '--no-tags', '--no-recurse-submodules', '--no-write-fetch-head', '--quiet', '--', repoUrl, refspec],
      { signal: watchdog.signal, errorCode: 'GIT_FETCH_FAILED' },
    );
  } catch (err) {
    if (tooBig) fail('TOO_LARGE', `repository fetch exceeded ${limits.maxRepoBytes} bytes`);
    if (watchdog.signal.aborted) fail('TIMEOUT', 'git fetch timed out or was aborted');
    throw err;
  } finally {
    clearInterval(timer);
    ctx.signal.removeEventListener('abort', onAbort);
  }
  if ((await dirSize(gitDir)) > limits.maxRepoBytes) fail('TOO_LARGE', `repository fetch exceeded ${limits.maxRepoBytes} bytes`);

  const rp = await git(['--git-dir', gitDir, 'rev-parse', '--verify', '--quiet', '--end-of-options', 'refs/fetched/target^{commit}'], {
    errorCode: 'REF_NOT_COMMIT',
  });
  const commit = rp.stdout.toString('utf8').trim().toLowerCase();
  if (!SHA1_HEX.test(commit)) fail('REF_NOT_COMMIT', 'could not resolve fetched ref to a commit');
  if (ref.kind === 'sha' && commit !== ref.value) fail('REF_MISMATCH', 'fetched commit does not match requested SHA');

  const lt = await git(['--git-dir', gitDir, 'ls-tree', '-z', '--full-tree', commit, '--', path]);
  const entries = lt.stdout.toString('utf8').split('\0').filter(Boolean);
  const entry = entries
    .map((e) => /^(\d{6}) (\w+) ([0-9a-f]{40})\t(.*)$/s.exec(e))
    .find((m) => m && m[4] === path);
  if (!entry) fail('NOT_FOUND', `${path} not found at ${commit}`);
  const [, mode, type, blob] = entry;
  if (type !== 'blob' || (mode !== '100644' && mode !== '100755')) {
    fail('NOT_A_FILE', `${path} is not a regular file (mode ${mode}, type ${type})`);
  }
  const sz = await git(['--git-dir', gitDir, 'cat-file', '-s', blob]);
  const size = Number(sz.stdout.toString('utf8').trim());
  if (!Number.isSafeInteger(size)) fail('BAD_RESPONSE', 'invalid blob size');
  if (size > limits.maxBytes) fail('TOO_LARGE', `${path} is ${size} bytes, limit is ${limits.maxBytes}`);

  // Stream the blob through an async queue into the staging file.
  const queue = [];
  let wake = null;
  let done = false;
  const pump = (async function* () {
    while (true) {
      if (queue.length) yield queue.shift();
      else if (done) return;
      else await new Promise((r) => (wake = r));
    }
  })();
  const push = (c) => {
    queue.push(c);
    wake?.();
    wake = null;
  };
  const catFile = git(['--git-dir', gitDir, 'cat-file', 'blob', blob], { onStdout: push }).finally(() => {
    done = true;
    wake?.();
  });
  const [digest] = await Promise.all([streamToFile(pump, tmpFile, { maxBytes: limits.maxBytes, expectedSize: size }), catFile]);
  if (digest.size !== size) fail('SIZE_MISMATCH', 'blob size mismatch');
  if (digest.gitBlobSha1 !== blob) fail('BLOB_MISMATCH', 'blob content does not match its object id');
  return { commit, url: repoUrl, blob, digest };
}
