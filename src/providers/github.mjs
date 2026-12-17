// GitHub / GitHub Enterprise Server via REST API.
import { downloadToFile, getJson, getText } from '../http.mjs';
import { fail, SHA1_HEX } from '../util.mjs';

const GITHUB_COM_ASSET_HOSTS = ['objects.githubusercontent.com', 'release-assets.githubusercontent.com'];

const encPath = (p) => p.split('/').map(encodeURIComponent).join('/');

export function githubEndpoints(source) {
  const isDotCom = source.url.hostname.toLowerCase() === 'github.com';
  const apiBase = isDotCom ? 'https://api.github.com' : `${source.url.origin}/api/v3`;
  const api = new URL(apiBase);
  const allowedHosts = new Set([api.host.toLowerCase(), ...source.redirectHosts]);
  if (isDotCom) GITHUB_COM_ASSET_HOSTS.forEach((h) => allowedHosts.add(h));
  return {
    apiBase,
    credentialOrigin: api.origin,
    allowedHosts,
    repoBase: `${apiBase}/repos/${encodeURIComponent(source.owner)}/${encodeURIComponent(source.repo)}`,
  };
}

const JSON_ACCEPT = { accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' };

async function resolveCommit(ep, ref, ctx, limits) {
  if (ref.kind === 'sha') {
    const text = await getText(`${ep.repoBase}/commits/${ref.value}`, ctx, {
      headers: { accept: 'application/vnd.github.sha', 'x-github-api-version': '2022-11-28' },
      maxBytes: 1024,
    });
    const sha = text.trim().toLowerCase();
    if (sha !== ref.value) fail('REF_MISMATCH', 'server resolved the commit to a different SHA');
    return sha;
  }
  const tagRef = `refs/tags/${ref.value}`;
  const refObj = await getJson(`${ep.repoBase}/git/ref/tags/${encPath(ref.value)}`, ctx, {
    headers: JSON_ACCEPT,
    maxBytes: limits.maxJsonBytes,
  });
  if (!refObj || Array.isArray(refObj) || refObj.ref !== tagRef) fail('REF_NOT_FOUND', `tag ${ref.value} not found`);
  let obj = refObj.object;
  for (let depth = 0; depth < 5 && obj?.type === 'tag'; depth++) {
    if (!SHA1_HEX.test(obj.sha ?? '')) fail('BAD_RESPONSE', 'invalid tag object SHA');
    const tagObj = await getJson(`${ep.repoBase}/git/tags/${obj.sha}`, ctx, {
      headers: JSON_ACCEPT,
      maxBytes: limits.maxJsonBytes,
    });
    obj = tagObj?.object;
  }
  if (obj?.type !== 'commit' || !SHA1_HEX.test(obj.sha ?? '')) fail('REF_NOT_COMMIT', `tag ${ref.value} does not point to a commit`);
  return obj.sha;
}

/** Fetch a file at an immutable commit. */
export async function githubFile({ source, ref, path, ctx, limits, tmpFile }) {
  const ep = githubEndpoints(source);
  Object.assign(ctx, { allowedHosts: ep.allowedHosts, credentialOrigin: ep.credentialOrigin });
  const commit = await resolveCommit(ep, ref, ctx, limits);
  const contentsUrl = `${ep.repoBase}/contents/${encPath(path)}?ref=${commit}`;
  const meta = await getJson(contentsUrl, ctx, { headers: JSON_ACCEPT, maxBytes: limits.maxJsonBytes });
  if (Array.isArray(meta) || meta?.type !== 'file') fail('NOT_A_FILE', `${path} is not a regular file at ${commit}`);
  if (meta.path !== path) fail('BAD_RESPONSE', 'contents API returned a different path');
  if (!Number.isSafeInteger(meta.size) || meta.size < 0) fail('BAD_RESPONSE', 'contents API returned invalid size');
  if (meta.size > limits.maxBytes) fail('TOO_LARGE', `${path} is ${meta.size} bytes, limit is ${limits.maxBytes}`);
  const blob = SHA1_HEX.test(meta.sha ?? '') ? meta.sha : null;
  const digest = await downloadToFile(contentsUrl, ctx, tmpFile, {
    headers: { accept: 'application/vnd.github.raw', 'x-github-api-version': '2022-11-28' },
    maxBytes: limits.maxBytes,
    expectedSize: meta.size,
  });
  if (digest.size !== meta.size) fail('SIZE_MISMATCH', 'downloaded size does not match repository metadata');
  if (blob && digest.gitBlobSha1 !== blob) fail('BLOB_MISMATCH', 'downloaded content does not match the repository blob');
  return { commit, url: contentsUrl, blob, digest };
}

/** Fetch a release asset attached to a tag. */
export async function githubAsset({ source, ref, asset, sha256, ctx, limits, tmpFile }) {
  const ep = githubEndpoints(source);
  Object.assign(ctx, { allowedHosts: ep.allowedHosts, credentialOrigin: ep.credentialOrigin });
  if (ref.kind !== 'tag') fail('INVALID_REF', 'release assets require a tag ref');
  const release = await getJson(`${ep.repoBase}/releases/tags/${encPath(ref.value)}`, ctx, {
    headers: JSON_ACCEPT,
    maxBytes: limits.maxJsonBytes,
  });
  if (release?.tag_name !== ref.value || !Array.isArray(release.assets)) fail('BAD_RESPONSE', 'unexpected release response');
  const matches = release.assets.filter((a) => a && a.name === asset);
  if (matches.length !== 1) fail('ASSET_NOT_FOUND', `asset ${asset} not found in release ${ref.value}`);
  const a = matches[0];
  let assetUrl;
  try {
    assetUrl = new URL(a.url);
  } catch {
    fail('BAD_RESPONSE', 'asset URL is invalid');
  }
  if (assetUrl.origin !== ep.credentialOrigin || !assetUrl.pathname.startsWith(new URL(`${ep.repoBase}/releases/assets/`).pathname)) {
    fail('HOST_NOT_ALLOWED', 'asset URL is outside the repository API');
  }
  if (Number.isSafeInteger(a.size) && a.size > limits.maxBytes) fail('TOO_LARGE', `asset is ${a.size} bytes, limit is ${limits.maxBytes}`);
  if (typeof a.digest === 'string' && /^sha256:[0-9a-f]{64}$/i.test(a.digest) && a.digest.slice(7).toLowerCase() !== sha256) {
    fail('CHECKSUM_MISMATCH', 'release asset digest published by the server does not match the expected sha256');
  }
  const commit = await resolveCommit(ep, ref, ctx, limits);
  const digest = await downloadToFile(assetUrl.href, ctx, tmpFile, {
    headers: { accept: 'application/octet-stream', 'x-github-api-version': '2022-11-28' },
    maxBytes: limits.maxBytes,
  });
  if (Number.isSafeInteger(a.size) && digest.size !== a.size) fail('SIZE_MISMATCH', 'downloaded size does not match asset metadata');
  return { commit, url: assetUrl.href, blob: null, digest };
}
