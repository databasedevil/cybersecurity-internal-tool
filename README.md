<img src="assets/icon.svg" width="64" height="64" alt="">

# CyberSecurity Internal Tool

Dependency-free Node.js 22+ ESM CLI (`fetch-artifact`) for fetching and verifying external artifacts into a local staging workspace.

## Requirements

- **Node.js 22+** (`>=22.0.0`)
- No third-party npm dependencies required
- Backend implementation at `src/fetch.mjs` (relative to `bin/fetch-artifact.mjs`: `../src/fetch.mjs`)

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
| `--workspace <dir>` | `-w` | Workspace directory holding `staging/` and `manifest.jsonl` (default: `./workspace`) |
| `--ref <ref>` | `-r` | Git ref (tag or full commit SHA for `github`/`gitlab`; ref for `git`) |
| `--path <repo-path>` | `-p` | Repository-relative POSIX path (`github`/`gitlab` repo mode, or `git`) |
| `--asset <name>` | `-a` | Release asset filename (`github`/`gitlab` release mode; requires `--sha256`) |
| `--sha256 <hex>` | | 64-character hexadecimal SHA-256 checksum (required for `raw` and `--asset`) |
| `--token-env <var>` | | Environment variable name holding an optional private API token |
| `--help` | `-h` | Print usage and exit (`0`) |
| `--version` | `-v` | Print version and exit (`0`) |

### Strict Rules by Source Type

- **`github` / `gitlab`** (web repository root URL, HTTPS, no `.git` suffix):
  - **Repository path mode**: `--path <repo-path> --ref <tag-or-full-sha>` (`--sha256` optional). `--ref` must be a tag or a full 40/64-character commit SHA (not `HEAD`, `refs/heads/*`, or an abbreviated SHA).
  - **Release asset mode**: `--asset <filename> --ref <release-tag> --sha256 <64-hex>` (`--path` forbidden; `--ref` must be a release tag, not a commit SHA).
- **`raw`** (exact HTTPS file URL):
  - Requires `--sha256 <64-hex>`. Forbids `--ref`, `--path`, and `--asset`.
- **`git`** (HTTPS git repository URL):
  - Requires `--path <repo-path>` and `--ref <ref>`. Forbids `--asset`; `--sha256` is optional.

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

### Trusted Config Security Requirements

- **Treat `--config` as a trusted allowlist.** Only point `--config` at reviewed, version-controlled or administrator-approved configuration files; the tool relies on `config.sources` to define which external hosts and repositories are permitted.
- **HTTPS only:** Every `url` must use `https://` and must not include embedded credentials (`https://user:pass@...`) or `#` fragments.
- **No secrets in config or CLI arguments:** Secret keys (`token`, `secret`, `password`, `apiKey`, `headers`, etc.) are rejected in config files, and `--token` is rejected on the command line so secrets do not leak through shell history or process lists.

## Private API Tokens (`--token-env` Only)

Tokens are optional and read **exclusively when `--token-env <VAR>` is explicitly passed**:

- If `--token-env <VAR>` is specified, the CLI reads `process.env[VAR]` and fails if that variable is unset or empty.
- If `--token-env` is omitted, no token is passed (`token` is `undefined`). Ambient environment variables (such as `GITHUB_TOKEN`, `GH_TOKEN`, `GITLAB_TOKEN`, `GL_TOKEN`, or `ARTIFACT_TOKEN`) are **never** read automatically, preventing credentials from being forwarded to unrelated or self-hosted endpoints.

Error messages and stdout responses are checked/redacted against the active token before output.

## Workspace Layout

The CLI ensures `<workspace>/staging/` exists before invoking the backend and passes the resolved `workspace` path to `fetchArtifact`:

- `<workspace>/staging/` — temporary/staged downloads or checkouts managed by the backend
- `<workspace>/manifest.jsonl` — append-only JSON Lines manifest written by the backend

## Backend Contract

`bin/fetch-artifact.mjs` lazily imports `../src/fetch.mjs` only after argument, config, and request validation succeed (so `--help`, `--version`, and invalid invocations never import the backend).

Expected export in `src/fetch.mjs`:

```js
export async function fetchArtifact({
  config,    // Validated { sources: { [alias]: { type, url } } }
  workspace, // Absolute path to workspace directory
  source,    // Source alias string
  ref,       // string | undefined
  path,      // string | undefined
  asset,     // string | undefined
  sha256,    // lowercase 64-hex string | undefined
  token,     // string | undefined (from env only)
}) {
  // Returns a JSON-safe object to be printed to stdout
}
```

## Offline Examples (Inert)

Using [`sources.example.json`](sources.example.json):

```sh
# GitHub repo path at full commit SHA
node bin/fetch-artifact.mjs -c sources.example.json -s example-github -p rules/default.yaml -r 0123456789abcdef0123456789abcdef01234567

# GitLab release asset with required SHA-256
node bin/fetch-artifact.mjs -c sources.example.json -s example-gitlab -a tool-linux-amd64.tar.gz -r v1.2.3 --sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855

# Raw exact HTTPS file with required SHA-256
node bin/fetch-artifact.mjs -c sources.example.json -s example-raw --sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855

# Git HTTPS repo path + ref
node bin/fetch-artifact.mjs -c sources.example.json -s example-git -p policies/baseline.json -r v2.0.0
```

## Testing

Run the test suite using Node's built-in `node --test` runner (discovers tests across the repository, including the offline CLI tests in `cli-test/`):

```sh
npm test
```
