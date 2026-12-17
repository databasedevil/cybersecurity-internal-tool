// GitLab (gitlab.com or self-managed at the host root) via REST API v4.
import { downloadToFile, excludeEndpointHostnames, getJson, hostnameOf, request, verifyRepoBlob } from '../http.mjs';
import { fail, SHA1_HEX, SHA256_HEX } from '../util.mjs';

const TREE_PAGE = 100;
const MAX_TREE_PAGES = 100;
const encPath = (p) => p.split('/').map(encodeURIComponent).join('/');

export function gitlabEndpoints(source) {
  const apiBase = `${source.url.origin}/api/v4`;
  const host = source.url.host.toLowerCase();
  // Never the configured hostname on any port: a bare allowlisted hostname must not admit host:443 for host:8443.
  const downloadHosts = excludeEndpointHostnames(source.redirectHosts, source.url);
  return {
    apiBase,
    origin: source.url.origin,
    credentialOrigin: source.url.origin,
    // Requests may only start on the configured host; explicitly trusted download hosts are reached via redirect
    // or as a release link (never with credentials).
    allowedHosts: new Set([host]),
    downloadHosts,
    projectPath: source.projectPath,
    projectBase: `${apiBase}/projects/${encodeURIComponent(source.projectPath)}`,
    webBase: `${source.url.origin}/${source.projectPath}`,
  };
}

function useEndpoints(source, ctx) {
  const ep = gitlabEndpoints(source);
  Object.assign(ctx, { allowedHosts: ep.allowedHosts, credentialOrigin: ep.credentialOrigin });
  return ep;
}

async function resolveTag(ep, tag, ctx, limits) {
  const t = await getJson(`${ep.projectBase}/repository/tags/${encodeURIComponent(tag)}`, ctx, { maxBytes: limits.maxJsonBytes });
  if (t?.name !== tag) fail('REF_NOT_FOUND', `tag ${tag} not found`);
  const id = String(t?.commit?.id ?? '').toLowerCase();
  if (!SHA1_HEX.test(id)) fail('REF_NOT_COMMIT', `tag ${tag} does not point to a commit`);
  return id;
}

async function resolveCommit(ep, ref, ctx, limits) {
  if (ref.kind === 'tag') return resolveTag(ep, ref.value, ctx, limits);
  const c = await getJson(`${ep.projectBase}/repository/commits/${ref.value}`, ctx, { maxBytes: limits.maxJsonBytes });
  if (String(c?.id ?? '').toLowerCase() !== ref.value) fail('REF_MISMATCH', 'server resolved the commit to a different SHA');
  return ref.value;
}

async function assertTagStable(ep, ref, commit, ctx, limits) {
  if (ref.kind !== 'tag') return;
  if ((await resolveTag(ep, ref.value, ctx, limits)) !== commit) fail('REF_MOVED', `tag ${ref.value} moved during the fetch`);
}

/** URL of one page of the repository tree for a directory (exported so tests build identical URLs). */
export function gitlabTreeUrl(projectBase, dir, commit, page) {
  const q = new URLSearchParams();
  if (dir) q.set('path', dir);
  q.set('ref', commit);
  q.set('per_page', String(TREE_PAGE));
  q.set('page', String(page));
  return `${projectBase}/repository/tree?${q}`;
}

/** Find the tree entry for path at commit: rejects symlinks, submodules and anything that is not a blob. */
async function treeEntry(ep, path, commit, ctx, limits) {
  const dir = path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '';
  for (let page = 1; page <= MAX_TREE_PAGES; page++) {
    const entries = await getJson(gitlabTreeUrl(ep.projectBase, dir, commit, page), ctx, { maxBytes: limits.maxJsonBytes });
    if (!Array.isArray(entries)) fail('BAD_RESPONSE', 'unexpected tree response');
    const e = entries.find((x) => x && x.path === path);
    if (e) {
      if (e.type !== 'blob' || (e.mode !== '100644' && e.mode !== '100755')) {
        fail('NOT_A_FILE', `${path} is not a regular file (mode ${e.mode}, type ${e.type})`);
      }
      const id = String(e.id ?? '').toLowerCase();
      if (!SHA1_HEX.test(id)) fail('BAD_RESPONSE', 'tree entry has an invalid blob id');
      return id;
    }
    if (entries.length < TREE_PAGE) fail('NOT_FOUND', `${path} not found at ${commit}`);
  }
  fail('TOO_LARGE', `directory of ${path} has too many entries to verify`);
}

export async function gitlabFile({ source, ref, path, sha256, ctx, limits, tmpFile }) {
  const ep = useEndpoints(source, ctx);
  const commit = await resolveCommit(ep, ref, ctx, limits);
  const treeBlob = await treeEntry(ep, path, commit, ctx, limits);
  const fileBase = `${ep.projectBase}/repository/files/${encodeURIComponent(path)}`;
  // HEAD returns metadata headers only (blob id, size, sha256, path, commit) without the content.
  const { res: head } = await request(`${fileBase}?ref=${commit}`, ctx, { method: 'HEAD' });
  await head.body?.cancel().catch(() => {});
  const hdr = (n) => head.headers.get(n);
  const sizeHeader = hdr('x-gitlab-size');
  const size = sizeHeader !== null && /^\d+$/.test(sizeHeader) ? Number(sizeHeader) : null;
  if (sizeHeader !== null && (size === null || !Number.isSafeInteger(size))) fail('BAD_RESPONSE', 'invalid X-Gitlab-Size');
  const blobHeader = hdr('x-gitlab-blob-id');
  if (blobHeader !== null && !SHA1_HEX.test(blobHeader.toLowerCase())) fail('BAD_RESPONSE', 'invalid X-Gitlab-Blob-Id');
  const blob = blobHeader?.toLowerCase() ?? treeBlob;
  if (blob !== treeBlob) fail('BLOB_MISMATCH', 'file metadata disagrees with the repository tree');
  const contentSha = hdr('x-gitlab-content-sha256');
  if (contentSha !== null && !SHA256_HEX.test(contentSha.toLowerCase())) fail('BAD_RESPONSE', 'invalid X-Gitlab-Content-Sha256');
  const filePath = hdr('x-gitlab-file-path');
  if (filePath !== null && filePath !== path) fail('BAD_RESPONSE', 'files API returned a different path');
  const headCommit = hdr('x-gitlab-commit-id');
  if (headCommit !== null && headCommit.toLowerCase() !== commit) fail('REF_MISMATCH', 'files API answered for a different commit');
  if (size !== null && size > limits.maxBytes) fail('TOO_LARGE', `${path} is ${size} bytes, limit is ${limits.maxBytes}`);

  const digest = await downloadToFile(`${fileBase}/raw?ref=${commit}`, ctx, tmpFile, {
    headers: { accept: 'application/octet-stream' },
    maxBytes: limits.maxBytes,
    expectedSize: size,
    followRedirect: null,
  });
  if (size !== null && digest.size !== size) fail('SIZE_MISMATCH', 'downloaded size does not match repository metadata');
  if (contentSha !== null && digest.sha256 !== contentSha.toLowerCase()) fail('BLOB_MISMATCH', 'downloaded content does not match X-Gitlab-Content-Sha256');
  await verifyRepoBlob({ digest, blob, tmpFile, sha256, path });
  await assertTagStable(ep, ref, commit, ctx, limits);
  return { commit, url: `${ep.webBase}/-/blob/${commit}/${encPath(path)}`, blob, digest };
}

/**
 * Classify a release-asset URL: 'endpoint' for an approved URL of THIS project on the configured origin
 * (release download permalink for this tag, project upload, generic package), 'download' for an explicitly
 * trusted download host, otherwise false.
 */
function classifyAssetUrl(ep, tag, u) {
  if (u.protocol !== 'https:' || u.username || u.password || u.search || u.hash) return false;
  if (u.origin === ep.origin) {
    const p = u.pathname;
    const rel = `/${ep.projectPath}/-/releases/`;
    if (p.startsWith(rel)) {
      const rest = p.slice(rel.length);
      for (const t of new Set([encodeURIComponent(tag), encPath(tag), tag])) {
        if (rest.startsWith(`${t}/downloads/`) && rest.length > `${t}/downloads/`.length) return 'endpoint';
      }
      return false;
    }
    if (new RegExp(`^/${ep.projectPath.replace(/[.]/g, '\\.')}/uploads/[0-9a-f]{32}/[^/]+$`).test(p)) return 'endpoint';
    const pkg = `${new URL(ep.projectBase).pathname}/packages/generic/`;
    if (p.startsWith(pkg) && p.length > pkg.length) return 'endpoint';
    return false;
  }
  // Same hostname on another port is a different endpoint, never a trusted download host.
  if (hostnameOf(u.host) === hostnameOf(new URL(ep.origin).host)) return false;
  return ep.downloadHosts.has(u.host.toLowerCase()) ? 'download' : false;
}

export async function gitlabAsset({ source, ref, asset, sha256, ctx, limits, tmpFile }) {
  const ep = useEndpoints(source, ctx);
  if (ref.kind !== 'tag') fail('INVALID_REF', 'release assets require a tag ref');
  if (!sha256) fail('CHECKSUM_REQUIRED', 'sha256 is required for release assets');
  const release = await getJson(`${ep.projectBase}/releases/${encodeURIComponent(ref.value)}`, ctx, {
    maxBytes: limits.maxJsonBytes,
  });
  if (release?.tag_name !== ref.value) fail('BAD_RESPONSE', 'unexpected release response');
  const links = Array.isArray(release?.assets?.links) ? release.assets.links : [];
  const matches = links.filter((l) => l && l.name === asset);
  if (matches.length !== 1) fail('ASSET_NOT_FOUND', `asset ${asset} not found in release ${ref.value}`);
  const link = matches[0];

  let assetUrl = null;
  let cls = false;
  let firstSeen = null;
  for (const candidate of [link.direct_asset_url, link.url]) {
    if (typeof candidate !== 'string') continue;
    let u;
    try {
      u = new URL(candidate);
    } catch {
      continue;
    }
    firstSeen ??= u;
    cls = classifyAssetUrl(ep, ref.value, u);
    if (cls) {
      assetUrl = u;
      break;
    }
  }
  if (!assetUrl) {
    if (!firstSeen) fail('BAD_RESPONSE', 'asset URL is invalid');
    if (firstSeen.protocol !== 'https:' || firstSeen.username || firstSeen.password) fail('INSECURE_URL', 'asset URL must be plain https');
    fail(firstSeen.origin === ep.origin ? 'URL_NOT_ALLOWED' : 'HOST_NOT_ALLOWED', 'release asset URL is not an approved endpoint of this project');
  }

  // Resolve the tag independently and cross-check the release's commit before downloading.
  const commit = await resolveTag(ep, ref.value, ctx, limits);
  const releaseCommit = String(release?.commit?.id ?? '').toLowerCase();
  if (releaseCommit && releaseCommit !== commit) fail('REF_CONFLICT', `release ${ref.value} commit ${releaseCommit} differs from tag commit ${commit}`);

  // A trusted download host is not on allowedHosts; let it start there for this one request, without credentials.
  const downloadCtx = cls === 'download' ? { ...ctx, allowedHosts: new Set([assetUrl.host.toLowerCase()]), credentialOrigin: null } : ctx;
  const digest = await downloadToFile(assetUrl.href, downloadCtx, tmpFile, {
    headers: { accept: 'application/octet-stream' },
    maxBytes: limits.maxBytes,
    followRedirect: (next) => classifyAssetUrl(ep, ref.value, next),
  });
  await assertTagStable(ep, ref, commit, ctx, limits);
  return { commit, url: assetUrl.href, blob: null, digest };
}
