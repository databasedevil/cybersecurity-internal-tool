//! Bridge from the native desktop GUI to the trusted Node CLI (`bin/fetch-artifact.mjs`).
//!
//! Safety properties:
//! - The CLI and its validation module are resolved from this crate's own source location
//!   (`env!("CARGO_MANIFEST_DIR")`'s parent), never from user input or the working directory.
//! - `node` is resolved from absolute `PATH` entries only and launched through `std::process::Command`
//!   with an argv vector: no shell, no string interpolation into a command line. Every option is passed
//!   in `--name=value` form so a value starting with `-` can never be read as another option.
//! - On Windows the child gets `CREATE_NO_WINDOW`, so no console window flashes up.
//! - `NODE_*` environment variables that can inject code or change module resolution
//!   (`NODE_OPTIONS`, `NODE_PATH`, ...) are removed from the child environment.
//! - Requests carry only the *name* of the token environment variable. The bridge never passes a token
//!   value on the command line; it reads the value only to redact it from diagnostics.
//! - Source listing uses the CLI's own `validateConfig` and returns only alias, type and URL (validation
//!   already rejects credentials, queries and fragments in URLs); usernames and other fields are not exposed.
//! - Fetched artifacts are never opened or executed; history only parses `manifest.jsonl` as JSON data.
//! - Child output is size-bounded and the child is killed after a timeout.

use serde_json::Value;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{ChildStderr, ChildStdout, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// One configured source, as listed by the trusted CLI validation.
#[derive(Clone, Debug)]
pub struct Source {
    pub alias: String,
    /// Source type: `github`, `gitlab`, `raw` or `git`.
    pub kind: String,
    pub url: String,
}

/// A fetch request from the GUI. Empty optional fields are omitted from the CLI call.
#[derive(Default, Debug, Clone)]
pub struct Request {
    pub config: String,
    pub workspace: String,
    pub source: String,
    pub reference: String,
    pub path: String,
    pub asset: String,
    pub sha256: String,
    /// Name of the environment variable holding the token (never the token itself).
    pub token_env: String,
}

/// Most manifest entries `history` returns.
pub const HISTORY_LIMIT: usize = 200;
/// Most bytes `history` reads from the end of `manifest.jsonl`.
const HISTORY_TAIL_BYTES: u64 = 4 * 1024 * 1024;
/// Most bytes kept from each of the child's stdout and stderr.
const MAX_OUTPUT_BYTES: u64 = 1024 * 1024;
/// Most characters of an error message shown to the user.
const MAX_ERROR_CHARS: usize = 2000;
/// Most characters accepted in one request field.
const MAX_FIELD_CHARS: usize = 4096;
const SOURCES_TIMEOUT: Duration = Duration::from_secs(30);
/// The CLI aborts a whole fetch after 5 minutes; allow a margin on top of that.
const FETCH_TIMEOUT: Duration = Duration::from_secs(6 * 60);
const SOURCE_KINDS: [&str; 4] = ["github", "gitlab", "raw", "git"];
/// `NODE_*` variables kept for the child: extra CA certificates only add trust anchors.
const NODE_ENV_KEEP: [&str; 1] = ["NODE_EXTRA_CA_CERTS"];

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Loads `config` through the CLI's own validation and lists its sources.
pub fn sources(config: &str) -> Result<Vec<Source>, String> {
    let config = absolute_input("config", config)?;
    let root = repo_root()?;
    let node = find_node()?;
    let validator = root.join("bin").join("cli-validation.mjs");
    if !validator.is_file() {
        return Err(format!("trusted validation module not found at {}", validator.display()));
    }
    let mut cmd = node_command(&node, &root);
    cmd.arg("--input-type=module")
        .arg("--eval")
        .arg(SOURCES_SCRIPT)
        .arg("--")
        .arg(&validator)
        .arg(&config);
    let out = run(cmd, SOURCES_TIMEOUT)?;
    if out.code != Some(0) {
        return Err(cli_error(&out.stderr, None));
    }
    parse_sources(&out.stdout)
}

/// Runs one fetch through the CLI and returns the manifest entry it printed.
pub fn fetch(req: Request) -> Result<Value, String> {
    let args = fetch_args(&req)?;
    let token = token_value(&req.token_env);
    let token = token.as_deref();
    let root = repo_root()?;
    let node = find_node()?;
    let mut cmd = node_command(&node, &root);
    cmd.arg(cli_path(&root)).args(&args);
    let out = run(cmd, FETCH_TIMEOUT).map_err(|e| redact(&e, token))?;
    if out.code != Some(0) {
        return Err(cli_error(&out.stderr, token));
    }
    if let Some(t) = token {
        if out.stdout.contains(t) {
            return Err("refusing CLI output that contains the token".to_string());
        }
    }
    let value: Value = serde_json::from_str(out.stdout.trim())
        .map_err(|_| "the fetch-artifact CLI printed output that is not valid JSON".to_string())?;
    if !value.is_object() {
        return Err("the fetch-artifact CLI printed JSON that is not an object".to_string());
    }
    Ok(value)
}

/// Reads `workspace/manifest.jsonl`, newest entry first, at most `HISTORY_LIMIT` entries.
/// A missing workspace or manifest gives an empty list; malformed lines are skipped.
pub fn history(workspace: &str) -> Result<Vec<Value>, String> {
    let workspace = absolute_input("workspace", workspace)?;
    read_history(&workspace.join("manifest.jsonl"), HISTORY_LIMIT, HISTORY_TAIL_BYTES)
}

/// Reads the source aliases, types and URLs of a config through `validateConfig`.
/// Config contents never reach stderr: JSON parse errors are reported without their message.
const SOURCES_SCRIPT: &str = r#"
const [validatorPath, configPath] = process.argv.slice(1);
try {
  const fs = await import('node:fs');
  const { pathToFileURL } = await import('node:url');
  const { validateConfig } = await import(pathToFileURL(validatorPath).href);
  let st;
  try {
    st = fs.statSync(configPath);
  } catch (e) {
    throw new Error('Unable to read config file: ' + (e && e.code ? e.code : 'unknown error'));
  }
  if (!st.isFile()) throw new Error('Config path is not a regular file.');
  if (st.size > 1048576) throw new Error('Config file is larger than 1 MiB.');
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  } catch {
    throw new Error('Config file is not valid JSON.');
  }
  const config = validateConfig(parsed);
  const list = Object.entries(config.sources).map(([alias, s]) => ({ alias, kind: s.type, url: s.url }));
  process.stdout.write(JSON.stringify(list));
} catch (e) {
  process.exitCode = 2;
  process.stderr.write('Error: ' + (e instanceof Error ? e.message : String(e)));
}
"#;

/// The repository root: the parent of this crate's directory, fixed at build time.
fn repo_root() -> Result<PathBuf, String> {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = crate_dir
        .parent()
        .ok_or_else(|| "the desktop crate has no parent directory".to_string())?;
    let cli = cli_path(root);
    if !cli.is_file() {
        return Err(format!("trusted CLI not found at {}", cli.display()));
    }
    Ok(root.to_path_buf())
}

fn cli_path(root: &Path) -> PathBuf {
    root.join("bin").join("fetch-artifact.mjs")
}

/// Finds `node` in absolute `PATH` entries only (a relative entry would resolve against the cwd).
fn find_node() -> Result<PathBuf, String> {
    let name = if cfg!(windows) { "node.exe" } else { "node" };
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
        .ok_or_else(|| "Node.js 22+ was not found on PATH".to_string())
}

fn node_command(node: &Path, root: &Path) -> Command {
    let mut cmd = Command::new(node);
    cmd.current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, _) in std::env::vars_os() {
        let upper = key.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("NODE_") && !NODE_ENV_KEEP.contains(&upper.as_str()) {
            cmd.env_remove(&key);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

struct RunOutput {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Reads at most `MAX_OUTPUT_BYTES`, then drains the rest so the child never blocks on a full pipe.
fn read_bounded<R: Read>(mut reader: R) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let _ = reader.by_ref().take(MAX_OUTPUT_BYTES + 1).read_to_end(&mut buf);
    let truncated = buf.len() as u64 > MAX_OUTPUT_BYTES;
    if truncated {
        buf.truncate(MAX_OUTPUT_BYTES as usize);
        let _ = io::copy(&mut reader, &mut io::sink());
    }
    (buf, truncated)
}

fn run(mut cmd: Command, timeout: Duration) -> Result<RunOutput, String> {
    let mut child = cmd.spawn().map_err(|e| format!("failed to start Node.js: {e}"))?;
    let stdout: Option<ChildStdout> = child.stdout.take();
    let stderr: Option<ChildStderr> = child.stderr.take();
    let (Some(stdout), Some(stderr)) = (stdout, stderr) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("failed to capture Node.js output".to_string());
    };
    let out_reader = thread::spawn(move || read_bounded(stdout));
    let err_reader = thread::spawn(move || read_bounded(stderr));
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                // The reader threads are left to finish on their own: a grandchild may still hold the pipes.
                return Err(format!(
                    "the fetch-artifact CLI did not finish within {} seconds and was stopped",
                    timeout.as_secs()
                ));
            }
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed to wait for Node.js: {e}"));
            }
        }
    };
    let (out, out_truncated) = out_reader
        .join()
        .map_err(|_| "reading CLI output failed".to_string())?;
    let (err, _) = err_reader
        .join()
        .map_err(|_| "reading CLI diagnostics failed".to_string())?;
    if out_truncated {
        return Err("the fetch-artifact CLI printed more output than allowed".to_string());
    }
    Ok(RunOutput {
        code: status.code(),
        stdout: String::from_utf8_lossy(&out).into_owned(),
        stderr: String::from_utf8_lossy(&err).into_owned(),
    })
}

/// Builds the CLI argv (after the script path) for a request.
fn fetch_args(req: &Request) -> Result<Vec<OsString>, String> {
    let config = absolute_input("config", &req.config)?;
    let workspace = absolute_input("workspace", &req.workspace)?;
    let source = req.source.trim();
    if !is_alias(source) {
        return Err("choose a valid source alias".to_string());
    }

    let mut args = vec![path_option("--config=", &config), path_option("--workspace=", &workspace)];
    args.push(OsString::from(format!("--source={source}")));
    for (flag, label, value) in [
        ("--ref=", "ref", &req.reference),
        ("--path=", "path", &req.path),
        ("--asset=", "asset", &req.asset),
        ("--sha256=", "sha256", &req.sha256),
    ] {
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        check_field(label, value)?;
        args.push(OsString::from(format!("{flag}{value}")));
    }
    let token_env = req.token_env.trim();
    if !token_env.is_empty() {
        if !is_env_name(token_env) {
            return Err(
                "token environment variable must be a variable name such as MY_API_TOKEN, not a token"
                    .to_string(),
            );
        }
        args.push(OsString::from(format!("--token-env={token_env}")));
    }
    Ok(args)
}

fn path_option(flag: &str, path: &Path) -> OsString {
    let mut arg = OsString::from(flag);
    arg.push(path.as_os_str());
    arg
}

fn check_field(label: &str, value: &str) -> Result<(), String> {
    if value.chars().count() > MAX_FIELD_CHARS {
        return Err(format!("{label} is too long"));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("{label} must not contain control characters"));
    }
    Ok(())
}

/// Resolves a user-supplied path against the GUI's working directory.
fn absolute_input(label: &str, value: &str) -> Result<PathBuf, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(format!("{label} path is required"));
    }
    check_field(label, value)?;
    let path = PathBuf::from(value);
    if path.is_absolute() {
        return Ok(path);
    }
    let cwd = std::env::current_dir().map_err(|e| format!("cannot resolve {label} path: {e}"))?;
    Ok(cwd.join(path))
}

/// Mirrors the CLI's alias pattern `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`.
fn is_alias(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphanumeric())
        && s.len() <= 64
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Mirrors the CLI's `^[A-Za-z_][A-Za-z0-9_]*$`.
fn is_env_name(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && s.len() <= 256
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The token value, read only so it can be redacted from diagnostics.
fn token_value(token_env: &str) -> Option<String> {
    let name = token_env.trim();
    if !is_env_name(name) {
        return None;
    }
    let value = std::env::var(name).ok()?;
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_string())
}

fn redact(text: &str, token: Option<&str>) -> String {
    match token {
        Some(t) if !t.is_empty() => text.replace(t, "[REDACTED]"),
        _ => text.to_string(),
    }
}

/// Turns CLI stderr into one short, redacted line.
fn cli_error(stderr: &str, token: Option<&str>) -> String {
    let lines: Vec<&str> = stderr
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && *l != "Run with --help for usage.")
        .map(|l| l.strip_prefix("Error: ").unwrap_or(l))
        .collect();
    let mut message = redact(&lines.join(" "), token);
    message.retain(|c| !c.is_control());
    if message.is_empty() {
        return "the fetch-artifact CLI failed without an error message".to_string();
    }
    if message.chars().count() > MAX_ERROR_CHARS {
        message = message.chars().take(MAX_ERROR_CHARS).collect::<String>() + "...";
    }
    message
}

fn parse_sources(stdout: &str) -> Result<Vec<Source>, String> {
    let bad = || "source validation printed an unexpected result".to_string();
    let value: Value = serde_json::from_str(stdout.trim()).map_err(|_| bad())?;
    let items = value.as_array().ok_or_else(bad)?;
    items
        .iter()
        .map(|item| {
            let field = |name: &str| item.get(name).and_then(Value::as_str).map(str::to_string);
            let (Some(alias), Some(kind), Some(url)) = (field("alias"), field("kind"), field("url")) else {
                return Err(bad());
            };
            if !is_alias(&alias) || !SOURCE_KINDS.contains(&kind.as_str()) || url.chars().any(char::is_control) {
                return Err(bad());
            }
            Ok(Source { alias, kind, url })
        })
        .collect()
}

fn read_history(file: &Path, limit: usize, tail_bytes: u64) -> Result<Vec<Value>, String> {
    let fail = |e: io::Error| format!("cannot read {}: {e}", file.display());
    let meta = match fs::symlink_metadata(file) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(fail(e)),
    };
    if !meta.file_type().is_file() {
        return Err(format!("{} is not a regular file", file.display()));
    }
    let mut f = fs::File::open(file).map_err(fail)?;
    let len = f.metadata().map_err(fail)?.len();
    let start = len.saturating_sub(tail_bytes);
    f.seek(SeekFrom::Start(start)).map_err(fail)?;
    let mut buf = Vec::new();
    f.take(tail_bytes).read_to_end(&mut buf).map_err(fail)?;

    let mut data: &[u8] = &buf;
    if start > 0 {
        // The first line is cut off by the tail window: drop it.
        match data.iter().position(|&b| b == b'\n') {
            Some(i) => data = &data[i + 1..],
            None => return Ok(Vec::new()),
        }
    }
    let mut entries = Vec::new();
    for line in data.split(|&b| b == b'\n').rev() {
        if entries.len() >= limit {
            break;
        }
        let Ok(text) = std::str::from_utf8(line) else { continue };
        let text = text.trim();
        if text.is_empty() {
            continue;
        }
        if let Ok(entry @ Value::Object(_)) = serde_json::from_str::<Value>(text) {
            entries.push(entry);
        }
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "fetcher-bridge-test-{}-{}-{nanos}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::SeqCst)
            ));
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
        fn str(&self) -> String {
            self.0.to_string_lossy().into_owned()
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn base_request(dir: &TempDir) -> Request {
        Request {
            config: dir.path().join("sources.json").to_string_lossy().into_owned(),
            workspace: dir.path().join("ws").to_string_lossy().into_owned(),
            source: "example-raw".into(),
            ..Request::default()
        }
    }

    fn strings(args: &[OsString]) -> Vec<String> {
        args.iter().map(|a| a.to_string_lossy().into_owned()).collect()
    }

    fn node_available() -> bool {
        let found = find_node().is_ok();
        if !found {
            eprintln!("skipping: node not found on PATH");
        }
        found
    }

    #[test]
    fn repo_root_holds_trusted_cli_and_validator() {
        let root = repo_root().unwrap();
        assert!(root.join("bin").join("fetch-artifact.mjs").is_file());
        assert!(root.join("bin").join("cli-validation.mjs").is_file());
        assert!(!root.ends_with("desktop"));
    }

    #[test]
    fn fetch_args_use_equals_form_and_skip_empty_fields() {
        let dir = TempDir::new();
        let mut req = base_request(&dir);
        req.reference = "-v".into();
        req.sha256 = format!(" {} ", "a".repeat(64));
        req.path = "   ".into();
        req.token_env = "MY_TOKEN".into();
        let args = strings(&fetch_args(&req).unwrap());
        assert!(args[0].starts_with("--config=") && args[0].ends_with("sources.json"));
        assert!(args[1].starts_with("--workspace=") && args[1].ends_with("ws"));
        assert_eq!(args[2], "--source=example-raw");
        assert!(args.contains(&"--ref=-v".to_string()));
        assert!(args.contains(&format!("--sha256={}", "a".repeat(64))));
        assert!(args.contains(&"--token-env=MY_TOKEN".to_string()));
        assert!(!args.iter().any(|a| a.starts_with("--path") || a.starts_with("--asset")));
        assert!(args.iter().all(|a| a.starts_with("--") && a.contains('=')));
    }

    #[test]
    fn fetch_args_make_relative_paths_absolute() {
        let req = Request {
            config: "sources.json".into(),
            workspace: "workspace".into(),
            source: "a".into(),
            ..Request::default()
        };
        let args = fetch_args(&req).unwrap();
        let config = args[0].to_string_lossy();
        let config = Path::new(config.strip_prefix("--config=").unwrap());
        assert!(config.is_absolute());
    }

    #[test]
    fn fetch_args_reject_missing_and_bad_fields() {
        let dir = TempDir::new();
        let ok = base_request(&dir);
        let with = |f: &dyn Fn(&mut Request)| {
            let mut req = ok.clone();
            f(&mut req);
            req
        };
        let cases = vec![
            with(&|r| r.config.clear()),
            with(&|r| r.workspace = "  ".into()),
            with(&|r| r.source.clear()),
            with(&|r| r.source = "-x".into()),
            with(&|r| r.source = "a b".into()),
            with(&|r| r.path = "a\nb".into()),
            with(&|r| r.reference = "v1\u{0}".into()),
            with(&|r| r.asset = "x".repeat(MAX_FIELD_CHARS + 1)),
            with(&|r| r.token_env = "ghp_secret value".into()),
            with(&|r| r.token_env = "1TOKEN".into()),
            with(&|r| r.token_env = "$(whoami)".into()),
            with(&|r| r.token_env = "A=B".into()),
        ];
        for req in cases {
            assert!(fetch_args(&req).is_err(), "accepted {req:?}");
        }
        assert!(fetch_args(&ok).is_ok());
    }

    #[test]
    fn env_and_alias_patterns_match_cli() {
        assert!(is_env_name("_A1") && is_env_name("GITHUB_TOKEN"));
        assert!(!is_env_name("") && !is_env_name("A-B") && !is_env_name("9A"));
        assert!(is_alias("a") && is_alias("Ex.ample_1-x") && is_alias(&"a".repeat(64)));
        assert!(!is_alias("") && !is_alias(".a") && !is_alias(&"a".repeat(65)) && !is_alias("a/b"));
    }

    #[test]
    fn cli_error_strips_noise_and_redacts_token() {
        let stderr = "Error: bad token s3cr3t here\nRun with --help for usage.\n";
        assert_eq!(cli_error(stderr, Some("s3cr3t")), "bad token [REDACTED] here");
        assert_eq!(cli_error("", None), "the fetch-artifact CLI failed without an error message");
        let long = cli_error(&"x".repeat(MAX_ERROR_CHARS * 2), None);
        assert_eq!(long.chars().count(), MAX_ERROR_CHARS + 3);
        assert_eq!(cli_error("Error: a\u{1b}[31mb", None), "a[31mb");
    }

    #[test]
    fn token_value_reads_only_valid_names() {
        assert_eq!(token_value("not a name"), None);
        assert_eq!(token_value(""), None);
        assert_eq!(token_value("FETCHER_BRIDGE_TEST_SURELY_UNSET_7Q"), None);
    }

    #[test]
    fn parse_sources_accepts_valid_and_rejects_unexpected() {
        let list = parse_sources(r#"[{"alias":"a","kind":"raw","url":"https://h/x","extra":1}]"#).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!((list[0].alias.as_str(), list[0].kind.as_str()), ("a", "raw"));
        for bad in [
            "",
            "{}",
            r#"[{"alias":"a","kind":"ftp","url":"https://h/x"}]"#,
            r#"[{"alias":"-a","kind":"raw","url":"https://h/x"}]"#,
            r#"[{"alias":"a","kind":"raw"}]"#,
            r#"[{"alias":"a","kind":"raw","url":"https://h/\nx"}]"#,
        ] {
            assert!(parse_sources(bad).is_err(), "accepted {bad}");
        }
        assert!(parse_sources("[]").unwrap().is_empty());
    }

    #[test]
    fn history_missing_manifest_or_workspace_is_empty() {
        let dir = TempDir::new();
        assert!(history(&dir.str()).unwrap().is_empty());
        let gone = dir.path().join("nope");
        assert!(history(&gone.to_string_lossy()).unwrap().is_empty());
        assert!(history("").is_err());
    }

    #[test]
    fn history_is_newest_first_bounded_and_skips_bad_lines() {
        let dir = TempDir::new();
        let mut text = String::new();
        for i in 0..5 {
            text.push_str(&format!("{{\"id\":\"{i}\"}}\r\n"));
        }
        text.push_str("not json\n[1,2]\n\n\u{0}\n");
        text.push_str("{\"id\":\"last\"}");
        fs::write(dir.path().join("manifest.jsonl"), text).unwrap();
        let all = history(&dir.str()).unwrap();
        let ids: Vec<&str> = all.iter().map(|v| v["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["last", "4", "3", "2", "1", "0"]);
        let few = read_history(&dir.path().join("manifest.jsonl"), 2, HISTORY_TAIL_BYTES).unwrap();
        assert_eq!(few.len(), 2);
        assert_eq!(few[1]["id"], "4");
    }

    #[test]
    fn history_tail_window_drops_partial_first_line() {
        let dir = TempDir::new();
        let file = dir.path().join("manifest.jsonl");
        fs::write(&file, "{\"id\":\"old-entry-with-long-padding\"}\n{\"id\":\"new\"}\n").unwrap();
        let tail = "{\"id\":\"new\"}\n".len() as u64 + 5;
        let entries = read_history(&file, 10, tail).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["id"], "new");
        assert!(read_history(&file, 10, 3).unwrap().is_empty());
    }

    #[test]
    fn history_rejects_non_file_manifest() {
        let dir = TempDir::new();
        fs::create_dir(dir.path().join("manifest.jsonl")).unwrap();
        assert!(history(&dir.str()).is_err());
    }

    #[test]
    fn history_entry_limit_is_bounded() {
        let dir = TempDir::new();
        let text: String = (0..HISTORY_LIMIT + 50).map(|i| format!("{{\"n\":{i}}}\n")).collect();
        fs::write(dir.path().join("manifest.jsonl"), text).unwrap();
        let entries = history(&dir.str()).unwrap();
        assert_eq!(entries.len(), HISTORY_LIMIT);
        assert_eq!(entries[0]["n"], HISTORY_LIMIT + 49);
    }

    // The tests below run the real Node CLI but stop at validation, before any network access.

    #[test]
    fn sources_lists_example_config_through_cli_validation() {
        if !node_available() {
            return;
        }
        let example = repo_root().unwrap().join("sources.example.json");
        let list = sources(&example.to_string_lossy()).unwrap();
        let kinds: Vec<&str> = list.iter().map(|s| s.kind.as_str()).collect();
        assert_eq!(kinds, ["github", "gitlab", "raw", "git"]);
        assert_eq!(list[2].alias, "example-raw");
        assert!(list.iter().all(|s| s.url.starts_with("https://")));
    }

    #[test]
    fn sources_rejects_invalid_configs_without_echoing_secrets() {
        if !node_available() {
            return;
        }
        let dir = TempDir::new();
        let cfg = dir.path().join("sources.json");
        let cfg_str = cfg.to_string_lossy().into_owned();

        fs::write(&cfg, r#"{"sources":{"a":{"type":"raw","url":"https://h/x","token":"hunter2-SECRET"}}}"#).unwrap();
        let err = sources(&cfg_str).unwrap_err();
        assert!(err.contains("token") && !err.contains("hunter2-SECRET"), "{err}");

        fs::write(&cfg, r#"{"sources":{"a":{"type":"raw","url":"https://user:pw-SECRET@h/x"}}}"#).unwrap();
        let err = sources(&cfg_str).unwrap_err();
        assert!(!err.contains("pw-SECRET"), "{err}");

        fs::write(&cfg, "{\"sources\": pw-SECRET").unwrap();
        let err = sources(&cfg_str).unwrap_err();
        assert!(err.contains("not valid JSON") && !err.contains("pw-SECRET"), "{err}");

        assert!(sources(&dir.path().join("missing.json").to_string_lossy()).is_err());
        assert!(sources(&dir.str()).unwrap_err().contains("not a regular file"));
    }

    #[test]
    fn fetch_reports_cli_validation_errors_offline() {
        if !node_available() {
            return;
        }
        let dir = TempDir::new();
        let example = repo_root().unwrap().join("sources.example.json");
        let mut req = base_request(&dir);
        req.config = example.to_string_lossy().into_owned();

        // raw sources require --sha256: rejected before any workspace or network access.
        let err = fetch(req.clone()).unwrap_err();
        assert!(err.contains("sha256"), "{err}");
        assert!(!dir.path().join("ws").exists());

        // A named but unset token variable is rejected before fetching.
        req.sha256 = "a".repeat(64);
        req.token_env = "FETCHER_BRIDGE_TEST_SURELY_UNSET_7Q".into();
        let err = fetch(req.clone()).unwrap_err();
        assert!(err.contains("FETCHER_BRIDGE_TEST_SURELY_UNSET_7Q"), "{err}");
        assert!(!dir.path().join("ws").exists());

        req.source = "unknown-alias".into();
        assert!(fetch(req).unwrap_err().contains("Unknown source alias"));
    }
}
