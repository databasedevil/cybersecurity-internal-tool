<img src="assets/icon.svg" width="64" height="64" alt="">

# CyberSecurity Internal Tool

Dependency-free Node.js 22+ ESM CLI (`fetch-artifact`) for fetching and verifying external artifacts into a local staging workspace.

## Requirements & Prerequisites

- **Node.js 22+** (`>=22.0.0`)
- No third-party npm dependencies required
- Backend implementation at `src/fetch.mjs` (relative to `bin/fetch-artifact.mjs`: `../src/fetch.mjs`)
- **Git CLI prerequisite (for `git` sources):** Using `"type": "git"` requires a `git` executable installed and available on `PATH`. The backend invokes `git` directly without a shell (`shell: false`) using HTTPS transport only (`protocol.allow=never`, `protocol.https.allow=always`, `http.followRedirects=false`, no hooks, no checkout). `github`, `gitlab`, and `raw` sources use Node's built-in `fetch` and do not require `git`.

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
- `redirectHosts` *(optional)*: array of bare hostnames (e.g. `["cdn.example.invalid"]`, `<= 253` chars, no scheme/port/path/wildcards) explicitly trusted as HTTPS redirect targets for `raw`, `github`, or `gitlab`
- `username` *(optional, `git` sources only)*: HTTP Basic auth username (`^[A-Za-z0-9._-]{1,64}$`) paired with `--token-env` when authenticating `git` over HTTPS (defaults to `x-access-token` in `src/providers/git.mjs` when omitted)

### Trusted Config & Explicit Redirect Trust

- **Treat `--config` as a trusted allowlist.** Only point `--config` at reviewed, version-controlled or administrator-approved configuration files; `config.sources` defines which external hosts and repositories are permitted.
- **HTTPS only, no URL secrets:** Every `url` must use `https://` and must not include embedded credentials (`https://user:pass@...` or `https://user@...`), query strings (`?`), or fragments (`#`).
- **No secrets in config or CLI arguments:** Secret keys (`token`, `secret`, `password`, `passwd`, `apiKey`, `api_key`, `auth`, `authorization`, `credentials`, `headers`, `privateKey`, `private_key`) are rejected in config files, and `--token` is rejected on the command line so secrets do not leak through shell history or process lists.
- **Explicit redirect trust:** HTTP requests use manual redirect handling (`redirect: 'manual'`, up to `5` redirects). Redirects must stay on `https://` (downgrades to `http://` are refused) and target only allowlisted hosts:
  - `raw`: configured source host + `redirectHosts`
  - `github`: `api.github.com` (or `<origin>` for self-hosted GitHub Enterprise), plus `objects.githubusercontent.com` and `release-assets.githubusercontent.com` on `github.com`, + `redirectHosts`
  - `gitlab`: configured source host + `redirectHosts`
  - `git`: HTTP redirects are disabled (`http.followRedirects=false`)
- **Cross-origin token isolation:** Any `--token-env` Bearer token is attached **only** when the request URL's `origin` matches the source's API/configured `credentialOrigin`; redirects to CDN hosts or `redirectHosts` drop the `Authorization` header.

## Private Tokens (`--token-env` Only)

Tokens are optional and read **exclusively when `--token-env <VAR>` is explicitly passed**:

- If `--token-env <VAR>` is specified, the CLI reads `process.env[VAR]` and fails if that variable is unset or empty.
- For `github`, `gitlab`, and `raw`, the token is sent as an `Authorization: Bearer <token>` header to `credentialOrigin` only.
- For `git`, the token (with optional `username` or default `x-access-token`) is passed via `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_0` / `GIT_CONFIG_VALUE_0` (`http.<repoUrl>.extraHeader`) in the subprocess environment, never in `argv`.
- If `--token-env` is omitted, no token is passed (`token` is `undefined`). Ambient environment variables are **never** read automatically, preventing credentials from being forwarded to unrelated or self-hosted endpoints.

Error messages and stdout responses are checked/redacted against the active token before output.

## Workspace Layout & Trusted Local Workspace

The CLI ensures `<workspace>/staging/` exists before invoking the backend and passes the resolved `workspace` path to `fetchArtifact`:

- `<workspace>/staging/<YYYYMMDDTHHMMSSZ>-<uuid>/<sanitized-filename>` — staged artifact written read-only (`0o444`, never executable); temporary `.work/` scratch directories are removed on completion or failure.
- `<workspace>/manifest.jsonl` — append-only JSON Lines manifest written by the backend (`O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW`, mode `0o600`).

**Trusted local workspace requirement:** `--workspace` must point to a trusted local directory owned and controlled by the operator. While the backend verifies that `staging` is a real directory (not a symlink), opens `manifest.jsonl` with `O_NOFOLLOW`, isolates each fetch in a unique `<id>/.work` directory, and sanitizes output filenames, do not point `--workspace` at shared multi-user directories (such as `/tmp`) or untrusted/attacker-writable paths where existing files or parent symlinks could interfere with staged output.

## Manifest Fields (`manifest.jsonl`)

On success, `fetchArtifact` appends one JSON object per line to `<workspace>/manifest.jsonl` (and the CLI prints it to `stdout`):

| Field | Type | Description |
| --- | --- | --- |
| `schema` | `number` | Manifest schema version (`1`) |
| `id` | `string` | Unique staging run ID (`<YYYYMMDDTHHMMSSZ>-<uuid>`) |
| `fetchedAt` | `string` | ISO-8601 UTC timestamp |
| `source` | `string` | Configured source alias |
| `type` | `string` | `"github"`, `"gitlab"`, `"raw"`, or `"git"` |
| `url` | `string` | Redacted source/API/asset URL (userinfo/fragment stripped; sensitive query params replaced with `REDACTED`) |
| `ref` | `string \| null` | Requested ref (lowercased 40-hex SHA or tag), or `null` for `raw` |
| `commit` | `string \| null` | Resolved 40-hex commit SHA, or `null` for `raw` |
| `path` | `string \| null` | Repository-relative file path, or `null` for `raw` / `--asset` |
| `asset` | `string \| null` | Release asset filename, or `null` unless `--asset` mode |
| `sha256` | `string` | Computed lowercase 64-hex SHA-256 digest of the staged file |
| `sha256Verified` | `boolean` | `true` when `--sha256` was supplied and matched; `false` when `--sha256` was omitted in `--path` mode |
| `gitBlob` | `string \| null` | 40-hex Git blob SHA-1 verified from metadata/blob (`github`/`git` file, or `gitlab` file when `x-gitlab-blob-id` is returned), or `null` |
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
- **No branch refs or floating `HEAD`:** Branch refs (`refs/heads/*`) and `HEAD` are rejected. Note that upstream tags can still be moved by a repository administrator; pinning a 40-hex commit SHA and/or `--sha256` gives stronger immutability guarantees.
- **Single regular file or single release asset per run:** Directories, symlinks, and Git submodules/gitlinks are rejected; `--sha256` is optional in `--path` mode (where integrity falls back to HTTPS + Git blob SHA-1 unless `--sha256` is provided, recorded as `sha256Verified: false`).
- **Fixed default resource bounds (`DEFAULT_LIMITS` in `src/fetch.mjs`):** `256 MiB` max artifact size, `4 MiB` max API JSON response, `1 GiB` max bare repo size for `git` fetches, `5` max HTTP redirects, and `5 minutes` total operation timeout (not overridden via CLI flags).
- **Git server and self-hosted endpoint assumptions:** `git` fetches by 40-hex SHA require the remote Git server to allow fetching the requested commit SHA (`uploadpack.allowReachableSHA1InWant` / `allowAnySHA1InWant` / protocol v2); self-hosted `github` assumes `<origin>/api/v3` and self-managed `gitlab` assumes `<origin>/api/v4` at the host root.
- **No query parameters in `raw` URLs:** Signed or query-based `raw` download URLs cannot be placed directly in `config.sources.<alias>.url`; they can only be reached via a redirect from a query-free HTTPS URL into an explicitly listed `redirectHosts` entry.
- **Single-host manifest concurrency:** `manifest.jsonl` relies on single-write append calls without external file locks, assuming a trusted local filesystem rather than concurrent writes over networked filesystems.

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
