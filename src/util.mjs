// Shared helpers: errors, redaction, hashing, validation primitives.
import { createHash } from 'node:crypto';

export class ArtifactFetchError extends Error {
  /**
   * @param {string} code stable machine-readable error code
   * @param {string} message human readable, must never contain secrets
   */
  constructor(code, message, options) {
    super(message, options);
    this.name = 'ArtifactFetchError';
    this.code = code;
  }
}

export const fail = (code, message, options) => {
  throw new ArtifactFetchError(code, message, options);
};

export const SHA1_HEX = /^[0-9a-f]{40}$/;
export const SHA256_HEX = /^[0-9a-f]{64}$/;

// Query parameter names whose values are treated as secrets in recorded URLs.
const SENSITIVE_PARAM =
  /(token|sig|signature|secret|key|auth|credential|password|passwd|session|jwt|private|x-amz-|x-goog-|policy)/i;

/** Return a URL safe to log/persist: no userinfo, no fragment, sensitive query values redacted. */
export function redactUrl(input) {
  let u;
  try {
    u = new URL(String(input));
  } catch {
    return '[invalid-url]';
  }
  u.username = '';
  u.password = '';
  u.hash = '';
  for (const k of [...new Set(u.searchParams.keys())]) {
    if (SENSITIVE_PARAM.test(k)) u.searchParams.set(k, 'REDACTED');
  }
  return u.toString();
}

/**
 * Remove every occurrence of the given secrets (and their common encodings) from text. Every non-empty
 * secret is redacted however short: a 1-3 character token is still a credential, and an over-redacted
 * diagnostic is preferable to a leaked one. Longer variants go first so a short secret cannot split a
 * longer encoding and leave part of it readable.
 */
export function redactSecrets(text, secrets) {
  let out = String(text);
  const variants = new Set();
  for (const s of secrets) {
    if (typeof s !== 'string' || s.length === 0) continue;
    for (const v of [s, encodeURIComponent(s), Buffer.from(s).toString('base64')]) if (v) variants.add(v);
  }
  for (const v of [...variants].sort((a, b) => b.length - a.length)) out = out.split(v).join('[REDACTED]');
  return out;
}

/** Re-throw-safe copy of an error with secrets scrubbed from message and stack. */
export function sanitizeError(err, secrets) {
  if (!(err instanceof Error)) return new ArtifactFetchError('INTERNAL', redactSecrets(String(err), secrets));
  const code = err instanceof ArtifactFetchError ? err.code : err.name === 'AbortError' || err.name === 'TimeoutError' ? 'TIMEOUT' : 'INTERNAL';
  const message = redactSecrets(err.message, secrets);
  const out = new ArtifactFetchError(code, message);
  out.stack = redactSecrets(err.stack ?? '', secrets);
  return out;
}

export function hasControlChars(s) {
  // eslint-disable-next-line no-control-regex
  return /[\u0000-\u001f\u007f]/.test(s);
}

/**
 * Incremental hasher: SHA-256 always, plus the git blob SHA-1 when the final size is known up front
 * (git hashes "blob <size>\0" + content).
 */
export class ContentHasher {
  constructor(expectedSize) {
    this.sha256 = createHash('sha256');
    this.size = 0;
    this.expectedSize = expectedSize ?? null;
    if (this.expectedSize !== null) {
      this.gitSha1 = createHash('sha1');
      this.gitSha1.update(`blob ${this.expectedSize}\0`);
    }
  }
  update(chunk) {
    this.size += chunk.length;
    this.sha256.update(chunk);
    this.gitSha1?.update(chunk);
  }
  digest() {
    return {
      size: this.size,
      sha256: this.sha256.digest('hex'),
      gitBlobSha1: this.gitSha1 ? this.gitSha1.digest('hex') : null,
    };
  }
}
