<img src="assets/icon.svg" width="64" height="64" alt="">

# CyberSecurity Internal Tool

Dependency-free Node.js 22+ ESM CLI (`fetch-artifact`) for fetching and verifying external artifacts into a local staging workspace.

## Requirements & Prerequisites

- **Node.js 22+** (`>=22.0.0`)
- No third-party npm dependencies required
- Backend implementation at `src/fetch.mjs` (relative to `bin/fetch-artifact.mjs`: `../src/fetch.mjs`)
- **Git CLI prerequisite (for `git` sources):** Using `"type": "git"` requires a `git` executable installed and available on `PATH`. The backend invokes `git` directly without a shell (`shell: false`) using HTTPS transport only (`protocol.allow=never`, `protocol.https.allow=always`, `http.followRedirects=false`, no hooks, no checkout). `github`, `gitlab`, and `raw` sources use Node's built-in `fetch` and do not require `git`.

## Native desktop app

### Standalone Windows x64

Copy `artifact-fetcher.exe` to the destination PC and double-click it. The executable includes Node.js, MinGit and the CLI. It needs no checkout or separate runtime installation. On first launch it creates `%LOCALAPPDATA%\ArtifactFetcher\sources.json` from the example without overwriting an existing file. Edit it to list reviewed sources and click **Reload**. The default workspace is `%LOCALAPPDATA%\ArtifactFetcher\workspace`.

A background worker extracts the runtime once per process. Normal shutdown waits for active work before removing that process's runtime. Forced termination may leave temporary files. The extracted runtime includes `NODE-LICENSE.txt`, `mingit/LICENSE.txt` and component notices under `mingit/ucrt64/share/licenses/`.

To check a copy offline, run this PowerShell command from its directory. Exit code 0 means the bundled versions, example configuration and CLI rejection of a raw fetch without a checksum passed. Exit code 1 means a check failed. No window opens.

```powershell
(Start-Process -FilePath .\artifact-fetcher.exe -ArgumentList '--self-test' -Wait -PassThru).ExitCode
```

To build with stable Rust and a native linker on Windows x64, put [MinGit 2.56.1.2](https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.2/MinGit-2.56.1.2-64-bit.zip) in the bundle directory as `mingit.zip` and the [Node license](https://raw.githubusercontent.com/nodejs/node/v26.13.1/LICENSE) as `NODE-LICENSE.txt`. Point `FETCHER_NODE_EXE` at the official [Node.js 26.13.1 Windows x64 executable](https://nodejs.org/dist/v26.13.1/win-x64/node.exe). Adjust the paths and run from the repository root.

```powershell
$env:FETCHER_BUNDLE_DIR = 'C:\build\bundle'
$env:FETCHER_NODE_EXE = 'C:\build\node.exe'
cargo build --locked --release --features standalone --manifest-path desktop/Cargo.toml
```

The default output is `desktop\target\release\artifact-fetcher.exe`.

### Development build

Install stable Rust with Cargo and a native linker. Keep Node.js 22+ on `PATH` at runtime and retain the repository at its build location. The Rust interface uses the existing Node fetcher. Git sources also require Git on `PATH`.

From the repository root, run

```sh
cargo run --locked --manifest-path desktop/Cargo.toml
```

The app starts with the inert example configuration and the repository's `workspace/` directory. Choose a reviewed JSON configuration and a trusted workspace under **Sources and workspace** on narrow windows or in the left sidebar on wider windows. Each fetch checks the configuration against the SHA-256 digest captured when the sources were loaded. If the file changes, review it and click **Reload** before fetching again. Reloading or selecting a different source clears the form, including the token variable name.

Choose a file or release asset where supported. Enter only the environment variable name for private access. **Fetch artifact** stages the file without opening or executing it. Expand a **History** entry to inspect its recorded digest, verification status and provenance. History shows successful manifest entries for the selected workspace. Verification reflects the file at fetch time. History does not recheck the current file on disk.

Run desktop tests with `cargo test --locked --manifest-path desktop/Cargo.toml`.

## CLI Usage

```sh
node bin/fetch-artifact.mjs --config <file> --source <alias> [options]
```

Show help without loading the backend module:

```sh
node bin/fetch-artifact.mjs --help
```

### Options

| Flag | Short | Description |
| --- | --- | --- |
| `--config <file>` | `-c` | **(Required)** Path to a trusted JSON source configuration file |
| `--source <alias>` | `-s` | **(Required)** Source alias key inside `config.sources` |
| `--workspace <dir>` | `-w` | Trusted local workspace directory holding `staging/` and `manifest.jsonl` (default: `./workspace`) |
| `--ref <ref>` | `-r` | Git ref: plain tag or full 40-character hex commit SHA (plain tag only for `--asset`) |
| `--path <repo-path>` | `-p` | Repository-relative POSIX path (`github`/`gitlab` repo mode, or `git`; no `.git`, globs, or pathspec magic) |
| `--asset <name>` | `-a` | Release asset filename (`github`/`gitlab` release mode; requires `--sha256`) |
| `--sha256 <hex>` | | 64-character hexadecimal SHA-256 checksum (required for `raw` and `--asset`, without `sha256:` prefix) |
| `--token-env <var>` | | Environment variable name holding an optional private API or Git HTTPS token |
| `--help` | `-h` | Print usage and exit (`0`) |
| `--version` | `-v` | Print version and exit (`0`) |

### Strict Rules by Source Type

- **`github` / `gitlab`** (web repository root URL, HTTPS, no `.git` suffix, no query string or `#` fragment; `github` requires `https://host/owner/repo`, `gitlab` supports nested groups `https://host/group/.../project` without `/-/`):
  - **Repository path mode**: `--path <repo-path> --ref <40-hex-sha-or-tag>` (`--sha256` optional).
  - **Release asset mode**: `--asset <filename> --ref <release-tag> --sha256 <64-hex>` (`--path` forbidden; `--ref` must be a plain release tag, not a commit SHA).
- **`raw`** (exact HTTPS file URL, no query string or `#` fragment, cannot end with `/`):
  - Requires `--sha256 <64-hex>`. Forbids `--ref`, `--path`, and `--asset`.
- **`git`** (HTTPS git repository URL, no query string or `#` fragment):
  - Requires `--path <repo-path>` and `--ref <40-hex-sha-or-tag>`. Forbids `--asset`; `--sha256` is optional.

Across all of `github`, `gitlab`, and `git`:
- `--ref` accepts only a **full 40-character hex SHA-1 commit SHA** or a **plain tag name** (e.g., `v1.2.3`, `release/2026.1`).
- **64-character hex refs are explicitly rejected** so SHA-256 commit hashes are never misinterpreted as tag names.
- Abbreviated SHAs (`4–39` hex chars), qualified `refs/...` names (such as `refs/heads/main` or `refs/tags/v1.0.0`), symbolic refs (`HEAD`, `FETCH_HEAD`, `ORIG_HEAD`, `MERGE_HEAD`, `CHERRY_PICK_HEAD`), and disallowed git ref syntax (`..`, `//`, `@{`, `.lock`, leading/trailing `/`, trailing `.`) are rejected.

## Configuration & Trusted Config Model

See [`sources.example.json`](sources.example.json) for an inert example configuration:

```json
{
  "sources": {
    "example-github": {
      "type": "github",
      "url": "https://github.com/example-org/example-security-rules"
    }
  }
}
```

### Supported Source Entry Fields

Each entry under `config.sources.<alias>` supports:

- `type` *(required)*: `"github"`, `"gitlab"`, `"raw"`, or `"git"`
- `url` *(required)*: `https://` URL (`<= 2048` chars, no control characters, no embedded credentials, no `?` query string, no `#` fragment)
- `redirectHosts` *(optional)*: array of bare hostnames (e.g. `["cdn.example.invalid"]`, `<= 253` chars, no scheme/port/path/wildcards) explicitly trusted as HTTPS **download-only** redirect/asset-link targets for `raw`, `github` `--asset`, or `gitlab` `--asset` (never used for metadata or `--path` fetches, and never sent Bearer tokens)
- `username` *(optional, `git` sources only)*: HTTP Basic auth username (`^[A-Za-z0-9._-]{1,64}$`) paired with `--token-env` when authenticating `git` over HTTPS (defaults to `x-access-token` in `src/providers/git.mjs` when omitted)

### Trusted Config & Endpoint-Scoped Redirect / Credential Policy

- **Treat `--config` as a trusted allowlist.** Only point `--config` at reviewed, version-controlled or administrator-approved configuration files; `config.sources` defines which external hosts and repositories are permitted.
- **HTTPS only, no URL secrets:** Every `url` must use `https://` and must not include embedded credentials (`https://user:pass@...` or `https://user@...`), query strings (`?`), or fragments (`#`).
- **No secrets in config or CLI arguments:** Secret keys (`token`, `secret`, `password`, `passwd`, `apiKey`, `api_key`, `auth`, `authorization`, `credentials`, `headers`, `privateKey`, `private_key`) are rejected in config files, and `--token` is rejected on the command line so secrets do not leak through shell history or process lists.
- **Endpoint-specific redirect trust:** HTTP requests use manual redirect handling (`redirect: 'manual'`, up to `5` redirects; auto-redirecting `fetch` implementations are refused with `UNEXPECTED_REDIRECT`). Redirects must stay on `https://` (downgrades fail with `INSECURE_REDIRECT`), match exact `host` (`hostname[:port]`, so port changes are refused), and pass the endpoint's policy:
  - **Metadata (`getJson`/`getText`) and `--path` file downloads (`github`, `gitlab`):** redirects are **refused** (`UNEXPECTED_REDIRECT`), preventing repository or same-host endpoint pivots.
  - **`raw`:** starts on `source.url.host`; redirects are allowed **only** to a different host in `redirectHosts` (`'download'` class — same-host path pivots fail with `REDIRECT_NOT_ALLOWED`, while port changes and unlisted hosts fail with `HOST_NOT_ALLOWED`).
  - **`github`:** starts only on `api.github.com` (or `<origin>` for self-hosted GitHub Enterprise `/api/v3`). In `--asset` mode, the release asset URL must match `<repoBase>/releases/assets/<id>` (no query/fragment) and may redirect only to `objects.githubusercontent.com` / `release-assets.githubusercontent.com` (`github.com` only) or `redirectHosts` (excluding the API host; no same-host pivots).
  - **`gitlab`:** starts on `<origin>/api/v4`. In `--asset` mode, release links must have no query/fragment and point either to an approved project endpoint on `origin` (`/<projectPath>/-/releases/<tag>/downloads/...`, `/<projectPath>/uploads/<32-hex>/<name>`, or `/api/v4/projects/<encoded>/packages/generic/...`) or to a `redirectHosts` host (other same-host URLs fail with `URL_NOT_ALLOWED`). Redirects are re-validated by the same policy.
  - **`git`:** HTTP redirects are disabled (`http.followRedirects=false`).
- **Endpoint-scoped credentials:** Any `--token-env` Bearer token is attached **only** when `url.origin === credentialOrigin` **and** the request is the initial endpoint or an `'endpoint'`-classified redirect (GitLab project-scoped asset endpoints). Redirects classified as `'download'` (`raw` `redirectHosts`, GitHub release CDNs, GitLab `redirectHosts`) drop `Authorization`, and GitLab asset links starting on `redirectHosts` receive no credentials.

## Private Tokens (`--token-env` Only)

Tokens are optional and read **exclusively when `--token-env <VAR>` is explicitly passed**:

- If `--token-env <VAR>` is specified, the CLI reads `process.env[VAR]` and fails if that variable is unset or empty.
- For `github`, `gitlab`, and `raw`, the token is sent as an `Authorization: Bearer <token>` header to `credentialOrigin` only.
- For `git`, the token (with optional `username` or default `x-access-token`) is passed via `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_0` / `GIT_CONFIG_VALUE_0` (`http.<repoUrl>.extraHeader`) in the subprocess environment, never in `argv`.
- If `--token-env` is omitted, no token is passed (`token` is `undefined`). Ambient environment variables are **never** read automatically, preventing credentials from being forwarded to unrelated or self-hosted endpoints.

Error messages and stdout responses are checked/redacted against every non-empty active token (including short 1–3 character tokens) before output. Because the backend metadata guard (`checkSecrets` in `src/fetch.mjs`, which also checks URL-encoded and Base64 variants) and the CLI stdout guard reject any response whose serialized JSON contains the token substring, **very short tokens (such as 1–3 characters) or tokens that match benign metadata substrings** (in timestamps, UUIDs, refs, URLs, paths, or digests) can trigger conservative rejections (`INVALID_REQUEST` from the backend or refusal by the CLI output guard) as well as aggressive substring `[REDACTED]` masking in CLI error diagnostics. Use normal high-entropy tokens in practice.

## Workspace Layout & Trusted Local Workspace

The CLI ensures `<workspace>/staging/` exists before invoking the backend and passes the resolved `workspace` path to `fetchArtifact`:

- `<workspace>/staging/<YYYYMMDDTHHMMSSZ>-<uuid>/<sanitized-filename>` — staged artifact written read-only (`0o444`, never executable); temporary `.work/` scratch directories are removed on completion or failure.
- `<workspace>/manifest.jsonl` — JSON Lines manifest (POSIX mode `0o600`) updated atomically under `<workspace>/manifest.jsonl.lock` (`mkdir` lock, POSIX mode `0o700`, `20ms` retry polling until operation timeout): if `manifest.jsonl` exists, it is copied into `<lock>/manifest.jsonl`, the new entry is written and `fsync`ed, and `rename` replaces `manifest.jsonl` before removing the lock directory.

**POSIX `0600` mode vs. inherited Windows ACLs:** `0o600` (used for `manifest.jsonl` and temporary scratch/config files) and `0o700` (used for `manifest.jsonl.lock`) are POSIX permission modes. On POSIX platforms they restrict file/directory access to the owner; on Windows, Node.js POSIX mode bits do not configure NTFS ACLs—newly created files and directories inherit Windows ACLs from the parent `--workspace` directory (while `0o444` maps to the DOS read-only attribute). On Windows, ensure the `--workspace` directory itself has owner-only NTFS ACLs rather than relying on `0o600`/`0o700` modes.

**Trusted local workspace, lock costs & stale-lock precautions:** `--workspace` must point to a trusted local directory owned and controlled by the operator (do not use `/tmp` or untrusted/attacker-writable paths). The backend verifies that `staging` is a real directory (not a symlink) and `manifest.jsonl` (if present) is a regular file (`lstat`), isolates each fetch in `<id>/.work`, and sanitizes output filenames. Because each manifest update acquires `manifest.jsonl.lock` and copies the entire existing `manifest.jsonl` before `rename`, concurrent runs serialize and each update incurs `O(manifest size)` I/O and up to 2x manifest disk usage on a local filesystem. If a process is terminated hard (e.g. `SIGKILL` or power loss) while holding `manifest.jsonl.lock`, subsequent runs will block until `TIMEOUT` (`5 minutes`); before removing a leftover `manifest.jsonl.lock`, verify that no `fetch-artifact` process is actively running on that workspace (and check `<lock>/manifest.jsonl` if an interrupted update needs inspection).

## Manifest Fields (`manifest.jsonl`)

On success, `fetchArtifact` records one JSON object per line in `<workspace>/manifest.jsonl` (and the CLI prints it to `stdout`):

| Field | Type | Description |
| --- | --- | --- |
| `schema` | `number` | Manifest schema version (`1`) |
| `id` | `string` | Unique staging run ID (`<YYYYMMDDTHHMMSSZ>-<uuid>`) |
| `fetchedAt` | `string` | ISO-8601 UTC timestamp |
| `source` | `string` | Configured source alias |
| `type` | `string` | `"github"`, `"gitlab"`, `"raw"`, or `"git"` |
| `url` | `string` | Query-free, fragment-free, credential-free canonical provenance URL (web blob/release URL for `github`, web blob or approved asset URL for `gitlab`, configured URL for `raw`/`git`) |
| `ref` | `string \| null` | Requested ref (lowercased 40-hex SHA or tag), or `null` for `raw` |
| `commit` | `string \| null` | Resolved 40-hex commit SHA, or `null` for `raw` |
| `path` | `string \| null` | Repository-relative file path, or `null` for `raw` / `--asset` |
| `asset` | `string \| null` | Release asset filename, or `null` unless `--asset` mode |
| `sha256` | `string` | Computed lowercase 64-hex SHA-256 digest of the staged file |
| `sha256Verified` | `boolean` | `true` when `--sha256` was supplied and matched; `false` when `--sha256` was omitted in `--path` mode |
| `gitBlob` | `string \| null` | 40-hex Git blob SHA-1 verified from repository metadata/content (`github` `--path`, `git`, and `gitlab` `--path` via `X-Gitlab-Blob-Id` or tree entry), or `null` |
| `size` | `number` | Byte size of the staged file |
| `localPath` | `string` | POSIX path relative to `--workspace` (e.g. `staging/<id>/<filename>`) |

## Backend Contract

`bin/fetch-artifact.mjs` lazily imports `../src/fetch.mjs` only after argument, config, and request validation succeed (so `--help`, `--version`, and invalid invocations never import the backend).

Expected export in `src/fetch.mjs`:

```js
export async function fetchArtifact({
  config,    // Validated { sources: { [alias]: { type, url, redirectHosts?, username? } } }
  workspace, // Absolute path to workspace directory
  source,    // Source alias string
  ref,       // string | undefined
  path,      // string | undefined
  asset,     // string | undefined
  sha256,    // lowercase 64-hex string | undefined
  token,     // string | undefined (from env only)
}) {
  // Returns a JSON-safe manifest entry object to be printed to stdout
}
```

## Practical Limitations

- **SHA-1 Git commits only:** Only 40-character hex commit SHAs are supported; repositories using SHA-256 Git object format (64-hex commit SHAs) are not supported.
- **No branch refs, floating `HEAD`, or moved tags:** Branch refs (`refs/heads/*`) and `HEAD` are rejected. For tag refs on `github` and `gitlab`, the backend resolves the tag before downloading, cross-checks release target/commit SHAs (`REF_CONFLICT`), and re-resolves the tag afterward—failing with `REF_MOVED` and discarding the staged file if the tag moved mid-fetch. Because tags can still move between runs, pinning a 40-hex commit SHA and/or `--sha256` gives stronger immutability guarantees.
- **Integrity verification & single regular file / release asset:** Directories, symlinks, symlink-resolved paths (`github` `meta.path !== path`), and Git submodules/gitlinks are rejected (`NOT_A_FILE`). In `--path` mode, `--sha256` is optional (`sha256Verified: false` when omitted), but repository integrity is always checked: `github` (nested tag peeling up to `5` levels) and `gitlab` require a verifiable 40-hex blob SHA-1 (`INTEGRITY_UNAVAILABLE` if missing without `--sha256`) and verify the downloaded blob SHA-1 (`BLOB_MISMATCH`) even if metadata omits size; `gitlab` also cross-checks `HEAD` headers (`X-Gitlab-Size`, `X-Gitlab-Blob-Id`, `X-Gitlab-Content-Sha256`, `X-Gitlab-File-Path`, `X-Gitlab-Commit-Id`); `git` enforces `fsckObjects`, `cat-file -s`, and blob SHA-1. Streaming downloads enforce declared/expected sizes (`SIZE_MISMATCH`) and byte caps (`TOO_LARGE`). In `--asset` mode, `--sha256` is required (`CHECKSUM_REQUIRED`), and `github` pre-checks any server-supplied `sha256:` asset digest.
- **Git LFS pointers refused (`LFS_POINTER`):** Git LFS objects are not fetched. In `github` and `gitlab` `--path` mode, files `<= 1024` bytes matching the Git LFS pointer v1 header are rejected with `LFS_POINTER` unless `--sha256` is explicitly pinned to the pointer file's own digest.
- **Fixed default resource bounds (`DEFAULT_LIMITS` in `src/fetch.mjs`):** `256 MiB` max artifact size, `4 MiB` max API JSON response, `1 GiB` max bare repo size for `git` fetches, `5` max HTTP redirects, and `5 minutes` total operation timeout (not overridden via CLI flags).
- **GitLab limitations:** Self-managed `gitlab` assumes `<origin>/api/v4` at the host root (subpath installations are not supported). Repo `--path` lookups paginate `/repository/tree` (`per_page=100`, up to `100` pages / `10,000` entries per directory; larger directories fail with `TOO_LARGE`). Release `--asset` links must be query/fragment-free and restricted to project release downloads, project uploads, generic packages, or `redirectHosts`, and lack server-side asset checksums in release metadata (making `--sha256` mandatory).
- **Git server & GitHub Enterprise assumptions:** `git` fetches by 40-hex SHA require the remote Git server to allow fetching the requested commit SHA (`uploadpack.allowReachableSHA1InWant` / `allowAnySHA1InWant` / protocol v2); self-hosted `github` assumes `<origin>/api/v3`.
- **No query parameters in source or GitLab asset URLs:** Signed or query-based `raw` download URLs cannot be placed directly in `config.sources.<alias>.url`; they can only be reached via a redirect from a query-free HTTPS URL into an explicitly listed `redirectHosts` entry.
- **Local filesystem assumption for manifest locking:** `manifest.jsonl.lock` (`mkdir` + full-file `copyFile` + `rename`) assumes reliable local filesystem semantics rather than distributed/networked filesystems.

### Key Backend Error Codes (`ArtifactFetchError.code`)

- **Config, input & workspace:** `INVALID_CONFIG`, `INVALID_SOURCE`, `SOURCE_NOT_ALLOWED`, `INVALID_REQUEST`, `INVALID_REF`, `INVALID_PATH`, `INVALID_ASSET`, `INVALID_CHECKSUM`, `CHECKSUM_REQUIRED`, `INVALID_TOKEN`, `INVALID_WORKSPACE`, `MANIFEST_WRITE_FAILED`
- **HTTP, policy & transport:** `INSECURE_URL`, `INSECURE_REDIRECT`, `HOST_NOT_ALLOWED`, `URL_NOT_ALLOWED`, `REDIRECT_NOT_ALLOWED`, `UNEXPECTED_REDIRECT`, `BAD_REDIRECT`, `TOO_MANY_REDIRECTS`, `UNAUTHORIZED`, `NOT_FOUND`, `HTTP_ERROR`, `NETWORK_ERROR`, `BAD_RESPONSE`, `TIMEOUT`, `TOO_LARGE`
- **Integrity, refs & Git:** `CHECKSUM_MISMATCH`, `SIZE_MISMATCH`, `BLOB_MISMATCH`, `INTEGRITY_UNAVAILABLE`, `LFS_POINTER`, `NOT_A_FILE`, `ASSET_NOT_FOUND`, `REF_NOT_FOUND`, `REF_NOT_COMMIT`, `REF_MISMATCH`, `REF_CONFLICT`, `REF_MOVED`, `GIT_FETCH_FAILED`, `GIT_ERROR`

## Offline Examples (Inert)

Using [`sources.example.json`](sources.example.json):

```sh
# GitHub repo path at full 40-hex commit SHA
node bin/fetch-artifact.mjs -c sources.example.json -s example-github -p rules/default.yaml -r 0123456789abcdef0123456789abcdef01234567

# GitLab release asset with required SHA-256
node bin/fetch-artifact.mjs -c sources.example.json -s example-gitlab -a tool-linux-amd64.tar.gz -r v1.2.3 --sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855

# Raw exact HTTPS file with required SHA-256
node bin/fetch-artifact.mjs -c sources.example.json -s example-raw --sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855

# Git HTTPS repo path + tag or 40-hex SHA
node bin/fetch-artifact.mjs -c sources.example.json -s example-git -p policies/baseline.json -r v2.0.0
```

## Testing

Run the test suite using Node's built-in `node --test` runner (discovers tests across `test/` and `cli-test/`, completely offline):

```sh
npm test
```
