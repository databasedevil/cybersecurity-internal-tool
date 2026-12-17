// GitLab (gitlab.com or self-managed at the host root) via REST API v4.
import { downloadToFile, getJson, request } from '../http.mjs';
import { fail, SHA1_HEX } from '../util.mjs';

export function gitlabEndpoints(source) {
  const apiBase = `${source.url.origin}/api/v4`;
  return {
    apiBase,
    credentialOrigin: source.url.origin,
    allowedHosts: new Set([source.url.host.toLowerCase(), ...source.redirectHosts]),
    projectBase: `${apiBase}/projects/${encodeURIComponent(source.projectPath)}`,
  };
}

async function resolveCommit(ep, ref, ctx, limits) {
  if (ref.kind === 'sha') {
    const c = await getJson(`${ep.projectBase}/repository/commits/${ref.value}`, ctx, { maxBytes: limits.maxJsonBytes });
    if (String(c?.id ?? '').toLowerCase() !== ref.value) fail('REF_MISMATCH', 'server resolved the commit to a different SHA');
    return ref.value;
  }
  const t = await getJson(`${ep.projectBase}/repository/tags/${encodeURIComponent(ref.value)}`, ctx, {
    maxBytes: limits.maxJsonBytes,
  });
  if (t?.name !== ref.value) fail('REF_NOT_FOUND', `tag ${ref.value} not found`);
  const id = String(t?.commit?.id ?? '').toLowerCase();
  if (!SHA1_HEX.test(id)) fail('REF_NOT_COMMIT', `tag ${ref.value} does not point to a commit`);
  return id;
}

export async function gitlabFile({ source, ref, path, ctx, limits, tmpFile }) {
  const ep = gitlabEndpoints(source);
  Object.assign(ctx, { allowedHosts: ep.allowedHosts, credentialOrigin: ep.credentialOrigin });
  const commit = await resolveCommit(ep, ref, ctx, limits);
  const fileBase = `${ep.projectBase}/repository/files/${encodeURIComponent(path)}`;
  // HEAD returns metadata headers only (blob id, size) without the content.
  const { res: head } = await request(`${fileBase}?ref=${commit}`, ctx, { method: 'HEAD' });
  await head.body?.cancel().catch(() => {});
  const sizeHeader = head.headers.get('x-gitlab-size');
  const blobHeader = (head.headers.get('x-gitlab-blob-id') ?? '').toLowerCase();
  const size = sizeHeader !== null && /^\d+$/.test(sizeHeader) ? Number(sizeHeader) : null;
  const blob = SHA1_HEX.test(blobHeader) ? blobHeader : null;
  if (size !== null && size > limits.maxBytes) fail('TOO_LARGE', `${path} is ${size} bytes, limit is ${limits.maxBytes}`);
  const rawUrl = `${fileBase}/raw?ref=${commit}`;
  const digest = await downloadToFile(rawUrl, ctx, tmpFile, {
    headers: { accept: 'application/octet-stream' },
    maxBytes: limits.maxBytes,
    expectedSize: size,
  });
  if (size !== null && digest.size !== size) fail('SIZE_MISMATCH', 'downloaded size does not match repository metadata');
  if (blob && digest.gitBlobSha1 && digest.gitBlobSha1 !== blob) {
    fail('BLOB_MISMATCH', 'downloaded content does not match the repository blob');
  }
  return { commit, url: rawUrl, blob, digest };
}

export async function gitlabAsset({ source, ref, asset, ctx, limits, tmpFile }) {
  const ep = gitlabEndpoints(source);
  Object.assign(ctx, { allowedHosts: ep.allowedHosts, credentialOrigin: ep.credentialOrigin });
  if (ref.kind !== 'tag') fail('INVALID_REF', 'release assets require a tag ref');
  const release = await getJson(`${ep.projectBase}/releases/${encodeURIComponent(ref.value)}`, ctx, {
    maxBytes: limits.maxJsonBytes,
  });
  if (release?.tag_name !== ref.value) fail('BAD_RESPONSE', 'unexpected release response');
  const links = Array.isArray(release?.assets?.links) ? release.assets.links : [];
  const matches = links.filter((l) => l && l.name === asset);
  if (matches.length !== 1) fail('ASSET_NOT_FOUND', `asset ${asset} not found in release ${ref.value}`);
  const link = matches[0];
  let assetUrl;
  try {
    assetUrl = new URL(link.direct_asset_url ?? link.url);
  } catch {
    fail('BAD_RESPONSE', 'asset URL is invalid');
  }
  if (assetUrl.protocol !== 'https:' || assetUrl.username || assetUrl.password) fail('INSECURE_URL', 'asset URL must be plain https');
  // Asset links may point anywhere; only the configured host (or explicit redirectHosts) is allowed.
  const releaseCommit = String(release?.commit?.id ?? '').toLowerCase();
  const commit = SHA1_HEX.test(releaseCommit) ? releaseCommit : await resolveCommit(ep, ref, ctx, limits);
  const digest = await downloadToFile(assetUrl.href, ctx, tmpFile, {
    headers: { accept: 'application/octet-stream' },
    maxBytes: limits.maxBytes,
  });
  return { commit, url: assetUrl.href, blob: null, digest };
}
