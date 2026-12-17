// Input validation: config allowlist, refs, repository paths, asset names, checksums.
import { fail, hasControlChars, SHA1_HEX, SHA256_HEX } from './util.mjs';

export const SOURCE_TYPES = new Set(['github', 'gitlab', 'raw', 'git']);
const ALIAS_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const URL_SEGMENT_RE = /^[A-Za-z0-9_.~-]+$/;
const HOSTNAME_RE = /^[A-Za-z0-9.-]+$/;
// Symbolic refs git resolves outside refs/tags; matched case-insensitively (as the CLI does, and as
// case-insensitive filesystems resolve them).
const FORBIDDEN_REF_NAMES = new Set(['HEAD', 'FETCH_HEAD', 'ORIG_HEAD', 'MERGE_HEAD', 'CHERRY_PICK_HEAD']);

/** Parse an https URL that must carry no credentials, query or fragment. */
export function parseHttpsUrl(value, what, { allowQuery = false } = {}) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 2048 || hasControlChars(value)) {
    fail('INVALID_CONFIG', `${what} must be a non-empty https URL`);
  }
  let u;
  try {
    u = new URL(value);
  } catch {
    fail('INVALID_CONFIG', `${what} is not a valid URL`);
  }
  if (u.protocol !== 'https:') fail('INSECURE_URL', `${what} must use https`);
  if (u.username || u.password) fail('INVALID_CONFIG', `${what} must not embed credentials`);
  if (!u.hostname) fail('INVALID_CONFIG', `${what} has no host`);
  if (u.hash || value.includes('#')) fail('INVALID_CONFIG', `${what} must not contain a fragment`);
  if (!allowQuery && (u.search || value.includes('?'))) fail('INVALID_CONFIG', `${what} must not contain a query string`);
  return u;
}

function repoSegments(u, what) {
  const segs = u.pathname.replace(/\/+$/, '').split('/').slice(1);
  if (segs.length === 0 || segs.some((s) => !URL_SEGMENT_RE.test(s) || s === '.' || s === '..')) {
    fail('INVALID_CONFIG', `${what} must be a repository web URL like https://host/owner/repo`);
  }
  return segs;
}

/** Resolve and validate the configured source for an alias. */
export function resolveSource(config, alias) {
  if (!config || typeof config !== 'object' || !config.sources || typeof config.sources !== 'object') {
    fail('INVALID_CONFIG', 'config.sources must be an object');
  }
  if (typeof alias !== 'string' || !ALIAS_RE.test(alias)) fail('INVALID_SOURCE', 'source must be a valid alias');
  if (!Object.hasOwn(config.sources, alias)) fail('SOURCE_NOT_ALLOWED', `source "${alias}" is not in the allowlist`);
  const entry = config.sources[alias];
  if (!entry || typeof entry !== 'object') fail('INVALID_CONFIG', `source "${alias}" must be an object`);
  if (!SOURCE_TYPES.has(entry.type)) fail('INVALID_CONFIG', `source "${alias}" has unsupported type`);
  const what = `sources.${alias}.url`;
  const url = parseHttpsUrl(entry.url, what);

  const redirectHosts = new Set();
  if (entry.redirectHosts !== undefined) {
    if (!Array.isArray(entry.redirectHosts)) fail('INVALID_CONFIG', `sources.${alias}.redirectHosts must be an array`);
    for (const h of entry.redirectHosts) {
      if (typeof h !== 'string' || !HOSTNAME_RE.test(h) || h.length > 253) {
        fail('INVALID_CONFIG', `sources.${alias}.redirectHosts must contain bare hostnames`);
      }
      redirectHosts.add(h.toLowerCase());
    }
  }
  let username = null;
  if (entry.username !== undefined) {
    if (typeof entry.username !== 'string' || !/^[A-Za-z0-9._-]{1,64}$/.test(entry.username)) {
      fail('INVALID_CONFIG', `sources.${alias}.username is invalid`);
    }
    username = entry.username;
  }

  const source = { alias, type: entry.type, url, redirectHosts, username };
  if (entry.type === 'github') {
    const segs = repoSegments(url, what);
    if (segs.length !== 2) fail('INVALID_CONFIG', `${what} must be https://host/owner/repo`);
    if (segs[1].endsWith('.git')) fail('INVALID_CONFIG', `${what} must be the web URL (no .git suffix)`);
    source.owner = segs[0];
    source.repo = segs[1];
  } else if (entry.type === 'gitlab') {
    const segs = repoSegments(url, what);
    if (segs.length < 2) fail('INVALID_CONFIG', `${what} must be https://host/group/project`);
    if (segs.includes('-')) fail('INVALID_CONFIG', `${what} must be the project root URL`);
    if (segs.at(-1).endsWith('.git')) fail('INVALID_CONFIG', `${what} must be the web URL (no .git suffix)`);
    source.projectPath = segs.join('/');
  } else if (entry.type === 'git') {
    repoSegments(url, what);
  } else if (entry.type === 'raw') {
    if (url.pathname === '/' || url.pathname.endsWith('/')) fail('INVALID_CONFIG', `${what} must be an exact file URL`);
  }
  return source;
}

/** A ref is either a full 40-hex commit SHA or a conservative tag name. */
export function parseRef(ref) {
  if (typeof ref !== 'string' || ref.length === 0) fail('INVALID_REF', 'ref is required');
  const lower = ref.toLowerCase();
  if (SHA256_HEX.test(lower)) fail('INVALID_REF', '64-hex commit refs are unsupported; use a 40-hex SHA or tag');
  if (SHA1_HEX.test(lower)) return { kind: 'sha', value: lower };
  if (/^[0-9a-f]{4,39}$/i.test(ref)) fail('INVALID_REF', 'abbreviated commit SHAs are not accepted; use the full 40-character SHA');
  const ok =
    ref.length <= 200 &&
    /^[A-Za-z0-9][A-Za-z0-9._+/-]*$/.test(ref) &&
    !ref.includes('..') &&
    !ref.includes('//') &&
    !ref.endsWith('/') &&
    !ref.endsWith('.') &&
    !ref.endsWith('.lock') &&
    !ref.split('/').some((s) => s.startsWith('.') || s.endsWith('.lock')) &&
    !/^refs\//i.test(ref) &&
    !FORBIDDEN_REF_NAMES.has(ref.toUpperCase());
  if (!ok) fail('INVALID_REF', 'ref must be a full commit SHA or a plain tag name');
  return { kind: 'tag', value: ref };
}

/** Repository-relative POSIX file path; no traversal, no absolute, no oddities. */
export function parseRepoPath(p) {
  if (typeof p !== 'string' || p.length === 0 || p.length > 1024) fail('INVALID_PATH', 'path must be a non-empty string');
  if (hasControlChars(p) || p.includes('\\') || p.startsWith('/') || /^[A-Za-z]:/.test(p)) {
    fail('INVALID_PATH', 'path must be a relative POSIX path');
  }
  const segs = p.split('/');
  if (segs.some((s) => s === '' || s === '.' || s === '..')) fail('INVALID_PATH', 'path must not contain empty, "." or ".." segments');
  if (segs[0] === '.git' || segs.some((s) => s.toLowerCase() === '.git')) fail('INVALID_PATH', 'path must not address .git');
  if (segs[0].startsWith(':') || /[*?[\]]/.test(p)) fail('INVALID_PATH', 'path must not contain pathspec magic or globs');
  return p;
}

export function parseAssetName(a) {
  if (typeof a !== 'string' || a.length === 0 || a.length > 255) fail('INVALID_ASSET', 'asset must be a non-empty name');
  if (hasControlChars(a) || /[/\\]/.test(a) || a === '.' || a === '..') fail('INVALID_ASSET', 'asset must be a plain file name');
  return a;
}

export function parseSha256(v, { required, what }) {
  if (v === undefined || v === null || v === '') {
    if (required) fail('CHECKSUM_REQUIRED', `sha256 is required for ${what}`);
    return null;
  }
  if (typeof v !== 'string') fail('INVALID_CHECKSUM', 'sha256 must be a hex string');
  const s = v.trim().toLowerCase().replace(/^sha256:/, '');
  if (!SHA256_HEX.test(s)) fail('INVALID_CHECKSUM', 'sha256 must be 64 hex characters');
  return s;
}

export function parseToken(token) {
  if (token === undefined || token === null || token === '') return null;
  if (typeof token !== 'string' || token.length > 4096 || hasControlChars(token) || /\s/.test(token)) {
    fail('INVALID_TOKEN', 'token must be a single-line string without whitespace');
  }
  return token;
}

const WINDOWS_RESERVED = /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$/i;

/** Derive a safe local file name from an untrusted name. */
export function safeLocalName(name) {
  let n = String(name).normalize('NFC').replace(/[^A-Za-z0-9._-]/g, '_').replace(/^[.\-_]+/, '');
  n = n.replace(/\.+$/, '');
  if (n.toLowerCase().endsWith('.partial')) n += '_';
  if (n.length > 128) n = n.slice(0, 128);
  if (!n) n = 'artifact';
  if (WINDOWS_RESERVED.test(n)) n = `_${n}`;
  return n;
}
