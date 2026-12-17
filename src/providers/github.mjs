// GitHub / GitHub Enterprise Server via REST API.
import { downloadToFile, excludeEndpointHostnames, getJson, getText, verifyRepoBlob } from '../http.mjs';
import { fail, SHA1_HEX } from '../util.mjs';

// Release-asset CDNs used by github.com. Trusted for release-asset downloads ONLY (never metadata or files).
const GITHUB_COM_ASSET_HOSTS = ['objects.githubusercontent.com', 'release-assets.githubusercontent.com'];
const MAX_TAG_DEPTH = 5;

const encPath = (p) => p.split('/').map(encodeURIComponent).join('/');

export function githubEndpoints(source) {
  const isDotCom = source.url.hostname.toLowerCase() === 'github.com' && source.url.port === '';
  const apiBase = isDotCom ? 'https://api.github.com' : `${source.url.origin}/api/v3`;
  const api = new URL(apiBase);
  const repoPath = `${encodeURIComponent(source.owner)}/${encodeURIComponent(source.repo)}`;
  // Download hosts: explicit config redirectHosts plus (github.com only) the release CDNs; never the API or
  // configured hostname on any port (a bare allowlisted hostname must not turn ghe:8443 into ghe:443).
  const downloadHosts = excludeEndpointHostnames(
    [...source.redirectHosts, ...(isDotCom ? GITHUB_COM_ASSET_HOSTS : [])],
    api,
    ...(isDotCom ? [] : [source.url]),
  );
  return {
    apiBase,
    credentialOrigin: api.origin,
    // Requests may only START at the API host; downloads reach CDNs solely through an approved redirect.
    allowedHosts: new Set([api.host.toLowerCase()]),
    downloadHosts,
    repoBase: `${apiBase}/repos/${repoPath}`,
    webBase: `${source.url.origin}/${repoPath}`,
  };
}

const API_VERSION = { 'x-github-api-version': '2022-11-28' };
const JSON_ACCEPT = { accept: 'application/vnd.github+json', ...API_VERSION };

function useEndpoints(source, ctx) {
  const ep = githubEndpoints(source);
  Object.assign(ctx, { allowedHosts: ep.allowedHosts, credentialOrigin: ep.credentialOrigin });
  return ep;
}

async function verifyCommit(ep, sha, ctx) {
  const text = await getText(`${ep.repoBase}/commits/${sha}`, ctx, {
    headers: { accept: 'application/vnd.github.sha', ...API_VERSION },
    maxBytes: 1024,
  });
  if (text.trim().toLowerCase() !== sha) fail('REF_MISMATCH', 'server resolved the commit to a different SHA');
  return sha;
}

/** Resolve refs/tags/<tag> to a commit, peeling (nested) annotated tags and checking every object id. */
async function resolveTag(ep, tag, ctx, limits) {
  const tagRef = `refs/tags/${tag}`;
  const refObj = await getJson(`${ep.repoBase}/git/ref/tags/${encPath(tag)}`, ctx, {
    headers: JSON_ACCEPT,
    maxBytes: limits.maxJsonBytes,
  });
  if (!refObj || Array.isArray(refObj) || refObj.ref !== tagRef) fail('REF_NOT_FOUND', `tag ${tag} not found`);
  let obj = refObj.object;
  for (let depth = 0; obj?.type === 'tag'; depth++) {
    if (depth >= MAX_TAG_DEPTH) fail('REF_NOT_COMMIT', `tag ${tag} is nested more than ${MAX_TAG_DEPTH} levels`);
    const sha = String(obj.sha ?? '').toLowerCase();
    if (!SHA1_HEX.test(sha)) fail('BAD_RESPONSE', 'invalid tag object SHA');
    const tagObj = await getJson(`${ep.repoBase}/git/tags/${sha}`, ctx, { headers: JSON_ACCEPT, maxBytes: limits.maxJsonBytes });
    if (String(tagObj?.sha ?? '').toLowerCase() !== sha) fail('BAD_RESPONSE', 'tag object response does not match the requested SHA');
    obj = tagObj.object;
  }
  const sha = String(obj?.sha ?? '').toLowerCase();
  if (obj?.type !== 'commit' || !SHA1_HEX.test(sha)) fail('REF_NOT_COMMIT', `tag ${tag} does not point to a commit`);
  return sha;
}

function resolveCommit(ep, ref, ctx, limits) {
  return ref.kind === 'sha' ? verifyCommit(ep, ref.value, ctx) : resolveTag(ep, ref.value, ctx, limits);
}

/** After downloading, re-resolve a tag: a moved tag means the recorded commit would be unreliable. */
async function assertTagStable(ep, ref, commit, ctx, limits) {
  if (ref.kind !== 'tag') return;
  if ((await resolveTag(ep, ref.value, ctx, limits)) !== commit) fail('REF_MOVED', `tag ${ref.value} moved during the fetch`);
}

/** Fetch a file at an immutable commit. */
export async function githubFile({ source, ref, path, sha256, ctx, limits, tmpFile }) {
  const ep = useEndpoints(source, ctx);
  const commit = await resolveCommit(ep, ref, ctx, limits);
  const contentsUrl = `${ep.repoBase}/contents/${encPath(path)}?ref=${commit}`;
  const meta = await getJson(contentsUrl, ctx, { headers: JSON_ACCEPT, maxBytes: limits.maxJsonBytes });
  if (Array.isArray(meta) || meta?.type !== 'file') fail('NOT_A_FILE', `${path} is not a regular file at ${commit}`);
  // GitHub resolves a symlink to its target and reports the target's path: refuse that.
  if (meta.path !== path) fail('NOT_A_FILE', `${path} resolved to a different path (symlink?)`);
  if (meta.size !== undefined && (!Number.isSafeInteger(meta.size) || meta.size < 0)) {
    fail('BAD_RESPONSE', 'contents API returned invalid size');
  }
  const size = meta.size ?? null;
  if (size !== null && size > limits.maxBytes) fail('TOO_LARGE', `${path} is ${size} bytes, limit is ${limits.maxBytes}`);
  const blob = typeof meta.sha === 'string' && SHA1_HEX.test(meta.sha.toLowerCase()) ? meta.sha.toLowerCase() : null;
  if (!blob && !sha256) fail('INTEGRITY_UNAVAILABLE', `contents API returned no valid blob SHA for ${path}; pin --sha256 to fetch it`);
  const digest = await downloadToFile(contentsUrl, ctx, tmpFile, {
    headers: { accept: 'application/vnd.github.raw', ...API_VERSION },
    maxBytes: limits.maxBytes,
    expectedSize: size,
    followRedirect: null, // file content comes straight from the API; never via redirects
  });
  if (size !== null && digest.size !== size) fail('SIZE_MISMATCH', 'downloaded size does not match repository metadata');
  await verifyRepoBlob({ digest, blob, tmpFile, sha256, path });
  await assertTagStable(ep, ref, commit, ctx, limits);
  return { commit, url: `${ep.webBase}/blob/${commit}/${encPath(path)}`, blob, digest };
}

/** Fetch a release asset attached to a tag. */
export async function githubAsset({ source, ref, asset, sha256, ctx, limits, tmpFile }) {
  const ep = useEndpoints(source, ctx);
  if (ref.kind !== 'tag') fail('INVALID_REF', 'release assets require a tag ref');
  if (!sha256) fail('CHECKSUM_REQUIRED', 'sha256 is required for release assets');
  const release = await getJson(`${ep.repoBase}/releases/tags/${encPath(ref.value)}`, ctx, {
    headers: JSON_ACCEPT,
    maxBytes: limits.maxJsonBytes,
  });
  if (release?.tag_name !== ref.value || !Array.isArray(release.assets)) fail('BAD_RESPONSE', 'unexpected release response');
  if (release.draft === true) fail('BAD_RESPONSE', 'refusing draft release');
  const matches = release.assets.filter((a) => a && a.name === asset);
  if (matches.length !== 1) fail('ASSET_NOT_FOUND', `asset ${asset} not found in release ${ref.value}`);
  const a = matches[0];
  let assetUrl;
  try {
    assetUrl = new URL(a.url);
  } catch {
    fail('BAD_RESPONSE', 'asset URL is invalid');
  }
  const assetPath = new URL(`${ep.repoBase}/releases/assets/`).pathname;
  const id = assetUrl.pathname.startsWith(assetPath) ? assetUrl.pathname.slice(assetPath.length) : '';
  if (assetUrl.origin !== ep.credentialOrigin || !/^[1-9][0-9]{0,19}$/.test(id) || assetUrl.search || assetUrl.hash) {
    fail('HOST_NOT_ALLOWED', 'asset URL is not an asset endpoint of this repository');
  }
  if (a.id !== undefined && String(a.id) !== id) fail('BAD_RESPONSE', 'asset id does not match its URL');
  if (a.state !== undefined && a.state !== 'uploaded') fail('BAD_RESPONSE', `asset is in state ${a.state}`);
  if (a.size !== undefined && (!Number.isSafeInteger(a.size) || a.size < 0)) fail('BAD_RESPONSE', 'asset size is invalid');
  if (a.size !== undefined && a.size > limits.maxBytes) fail('TOO_LARGE', `asset is ${a.size} bytes, limit is ${limits.maxBytes}`);
  if (typeof a.digest === 'string' && a.digest.toLowerCase().startsWith('sha256:')) {
    if (!/^sha256:[0-9a-f]{64}$/i.test(a.digest)) fail('BAD_RESPONSE', 'release asset digest is malformed');
    if (a.digest.slice(7).toLowerCase() !== sha256) {
      fail('CHECKSUM_MISMATCH', 'release asset digest published by the server does not match the expected sha256');
    }
  }

  // Resolve the tag before downloading and cross-check it against the release.
  const commit = await resolveTag(ep, ref.value, ctx, limits);
  const target = String(release.target_commitish ?? '').toLowerCase();
  if (SHA1_HEX.test(target) && target !== commit) fail('REF_CONFLICT', `release ${ref.value} targets ${target} but the tag points to ${commit}`);

  const digest = await downloadToFile(assetUrl.href, ctx, tmpFile, {
    headers: { accept: 'application/octet-stream', ...API_VERSION },
    maxBytes: limits.maxBytes,
    expectedSize: a.size ?? null,
    // The API endpoint answers 200 or redirects to a release CDN / explicitly trusted host. No same-host pivots.
    followRedirect: (next) => (ep.downloadHosts.has(next.host.toLowerCase()) ? 'download' : false),
  });
  if (a.size !== undefined && digest.size !== a.size) fail('SIZE_MISMATCH', 'downloaded size does not match asset metadata');
  await assertTagStable(ep, ref, commit, ctx, limits);
  return {
    commit,
    url: `${ep.webBase}/releases/download/${encPath(ref.value)}/${encodeURIComponent(asset)}`,
    blob: null,
    digest,
  };
}
