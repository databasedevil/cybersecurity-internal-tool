//! Self-contained runtime for the `standalone` build (Windows x64).
//!
//! `build.rs` packs node.exe, its license, MinGit and the trusted CLI sources into one compressed
//! payload that is embedded in the EXE. [`root`] extracts it once per process into a fresh, uniquely
//! named directory under `%LOCALAPPDATA%\ArtifactFetcher\runtime\`:
//!
//! ```text
//! <root>/node.exe
//! <root>/NODE-LICENSE.txt
//! <root>/mingit/cmd/git.exe        (plus the rest of MinGit, licenses included)
//! <root>/src/**/*.mjs
//! <root>/bin/*.mjs
//! <root>/sources.example.json
//! ```
//!
//! Safety properties:
//! - Nothing from an earlier run is trusted: every process creates a new directory (`create_dir`, which
//!   fails if the name exists) and writes every file with `create_new`, so no pre-existing file is reused
//!   or overwritten.
//! - Every payload path is validated before use: a fixed set of top-level names, `/`-separated normal
//!   components only (no `..`, `.`, drive letters, backslashes, ADS colons, Windows device names or
//!   trailing dots/spaces), and no case-insensitive duplicates.
//! - The decompressed stream is bounded by its build-time length and its SHA-256 is checked; on any
//!   failure the partial directory is removed and an error returned.
//! - [`cleanup`] removes only the directory this process created.
//!
//! [`root`] does the extraction (hundreds of MB): call it from a worker thread, not the UI thread.
//! Without the `standalone` feature, [`root`] returns an error and [`cleanup`] does nothing.

#![cfg_attr(not(feature = "standalone"), allow(dead_code))]

use flate2::read::ZlibDecoder;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[cfg(feature = "standalone")]
mod embedded {
    include!(concat!(env!("OUT_DIR"), "/standalone_meta.rs"));
    pub static PAYLOAD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/standalone.bin"));
}

/// Must match `build.rs`.
const MAGIC: &[u8; 8] = b"AFSTD01\n";
const MAX_PATH_LEN: usize = 1024;
const MAX_FILES: usize = 200_000;

struct State {
    root: Option<PathBuf>,
    closed: bool,
}

static STATE: Mutex<State> = Mutex::new(State { root: None, closed: false });

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// The extracted runtime directory, extracting it on first use (once per process, thread-safe;
/// concurrent callers wait for the one extraction). A failed extraction can be retried. Fails after
/// [`cleanup`]. Expensive on first call: do not call from the UI thread.
pub fn root() -> Result<PathBuf, String> {
    let mut st = state();
    if let Some(r) = &st.root {
        return Ok(r.clone());
    }
    if st.closed {
        return Err("the standalone runtime has already been cleaned up".into());
    }
    let r = extract_embedded()?;
    st.root = Some(r.clone());
    Ok(r)
}

/// Removes the directory extracted by this process, if any (best effort), and stops further
/// extraction. Call at application exit, after child processes have ended.
pub fn cleanup() {
    let mut st = state();
    st.closed = true;
    if let Some(r) = st.root.take() {
        remove_owned(&r);
    }
}

#[cfg(feature = "standalone")]
fn extract_embedded() -> Result<PathBuf, String> {
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let local = match local {
        Some(p) if p.is_absolute() => p,
        _ => return Err("LOCALAPPDATA is not set to an absolute path".into()),
    };
    let base = local.join("ArtifactFetcher").join("runtime");
    fs::create_dir_all(&base).map_err(|e| format!("create {}: {e}", base.display()))?;
    let dir = create_unique_dir(&base)?;
    let result = unpack(embedded::PAYLOAD, &embedded::PAYLOAD_SHA256, embedded::PAYLOAD_LEN, &dir).and_then(|n| {
        if n != embedded::PAYLOAD_FILES {
            return Err(format!("runtime payload has {n} files, expected {}", embedded::PAYLOAD_FILES));
        }
        for required in ["node.exe", "mingit/cmd/git.exe", "bin/fetch-artifact.mjs"] {
            if !dir.join(required).is_file() {
                return Err(format!("runtime payload is missing {required}"));
            }
        }
        Ok(())
    });
    match result {
        Ok(()) => Ok(dir),
        Err(e) => {
            remove_owned(&dir);
            Err(format!("extract standalone runtime: {e}"))
        }
    }
}

#[cfg(not(feature = "standalone"))]
fn extract_embedded() -> Result<PathBuf, String> {
    Err("this build does not embed a runtime (build with the `standalone` feature)".into())
}

/// Creates a new directory with a unique name in `base`; never reuses an existing one.
fn create_unique_dir(base: &Path) -> Result<PathBuf, String> {
    use std::hash::{BuildHasher, Hasher};
    for attempt in 0u32..32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u128(nanos);
        h.write_u32(attempt);
        let dir = base.join(format!("run-{}-{:016x}", std::process::id(), h.finish()));
        match fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create {}: {e}", dir.display())),
        }
    }
    Err(format!("could not create a unique directory in {}", base.display()))
}

/// Removes a directory this process created; refuses anything that is not a real directory.
fn remove_owned(dir: &Path) {
    for attempt in 0..5 {
        match fs::symlink_metadata(dir) {
            Ok(m) if m.file_type().is_dir() => {}
            _ => return,
        }
        if fs::remove_dir_all(dir).is_ok() {
            return;
        }
        // Files may still be briefly locked by an exiting child process.
        std::thread::sleep(std::time::Duration::from_millis(100 << attempt));
    }
}

/// Checks a payload path: allowed top-level name, `/`-separated normal components only.
fn validate_rel(path: &str) -> Result<(), String> {
    let bad = || Err(format!("unsafe payload path {path:?}"));
    if path.is_empty() || path.len() > MAX_PATH_LEN {
        return bad();
    }
    let parts: Vec<&str> = path.split('/').collect();
    match parts[0] {
        "node.exe" | "NODE-LICENSE.txt" | "sources.example.json" if parts.len() == 1 => {}
        "mingit" | "src" | "bin" if parts.len() > 1 => {}
        _ => return bad(),
    }
    for p in parts {
        let stem = p.split('.').next().unwrap_or("").to_ascii_uppercase();
        let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
            || ((stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.len() == 4
                && stem.as_bytes()[3].is_ascii_digit());
        if p.is_empty()
            || p == "."
            || p == ".."
            || p.ends_with('.')
            || p.ends_with(' ')
            || reserved
            || p.chars().any(|c| c < ' ' || "\\:<>\"|?*".contains(c))
        {
            return bad();
        }
    }
    Ok(())
}

/// Hashes everything read and fails once more than `limit` bytes come out (decompression bound).
struct Bounded<R> {
    inner: R,
    hasher: Sha256,
    read: u64,
    limit: u64,
}

impl<R: Read> Read for Bounded<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read += n as u64;
        if self.read > self.limit {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "payload longer than expected"));
        }
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

fn read_array<const N: usize>(r: &mut impl Read) -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    r.read_exact(&mut b).map_err(|e| format!("truncated payload: {e}"))?;
    Ok(b)
}

/// Extracts a zlib-compressed payload into the empty directory `dest`; returns the file count.
/// Files are written before the digest is known: the caller must discard `dest` on error.
fn unpack(compressed: &[u8], sha256: &[u8; 32], len: u64, dest: &Path) -> Result<usize, String> {
    let mut r = Bounded { inner: ZlibDecoder::new(compressed), hasher: Sha256::new(), read: 0, limit: len };
    if &read_array::<8>(&mut r)? != MAGIC {
        return Err("payload has the wrong format".into());
    }
    let mut seen = HashSet::new();
    loop {
        let n = u32::from_le_bytes(read_array(&mut r)?) as usize;
        if n == 0 {
            break;
        }
        if n > MAX_PATH_LEN {
            return Err("payload path too long".into());
        }
        let mut name = vec![0u8; n];
        r.read_exact(&mut name).map_err(|e| format!("truncated payload: {e}"))?;
        let name = String::from_utf8(name).map_err(|_| "payload path is not UTF-8".to_string())?;
        validate_rel(&name)?;
        if !seen.insert(name.to_lowercase()) {
            return Err(format!("duplicate payload path {name:?}"));
        }
        if seen.len() > MAX_FILES {
            return Err("payload has too many files".into());
        }
        let size = u64::from_le_bytes(read_array(&mut r)?);
        let target = name.split('/').fold(dest.to_path_buf(), |p, c| p.join(c));
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .map_err(|e| format!("create {}: {e}", target.display()))?;
        let mut out = BufWriter::new(file);
        let copied = io::copy(&mut (&mut r).take(size), &mut out).map_err(|e| format!("write {name}: {e}"))?;
        if copied != size {
            return Err(format!("truncated payload in {name}"));
        }
        out.flush().map_err(|e| format!("write {name}: {e}"))?;
    }
    let mut extra = [0u8; 1];
    if r.read(&mut extra).map_err(|e| format!("payload: {e}"))? != 0 || r.read != len {
        return Err("payload length does not match".into());
    }
    if r.hasher.finalize().as_slice() != sha256 {
        return Err("payload SHA-256 does not match".into());
    }
    Ok(seen.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::ZlibEncoder, Compression};

    fn encode(files: &[(&str, &[u8])]) -> (Vec<u8>, [u8; 32], u64) {
        let mut raw = MAGIC.to_vec();
        for (name, data) in files {
            raw.extend((name.len() as u32).to_le_bytes());
            raw.extend(name.as_bytes());
            raw.extend((data.len() as u64).to_le_bytes());
            raw.extend(*data);
        }
        raw.extend(0u32.to_le_bytes());
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&raw).unwrap();
        (enc.finish().unwrap(), Sha256::digest(&raw).into(), raw.len() as u64)
    }

    fn temp_base(tag: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("af-runtime-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        base
    }

    #[test]
    fn unpacks_payload_into_layout() {
        let base = temp_base("ok");
        let dest = create_unique_dir(&base).unwrap();
        let files: &[(&str, &[u8])] = &[
            ("node.exe", b"MZnode"),
            ("NODE-LICENSE.txt", b"license"),
            ("sources.example.json", b"{}"),
            ("bin/fetch-artifact.mjs", b"// cli"),
            ("src/providers/git.mjs", b"// git"),
            ("mingit/cmd/git.exe", b"MZgit"),
            ("mingit/LICENSE.txt", b""),
        ];
        let (z, sha, len) = encode(files);
        assert_eq!(unpack(&z, &sha, len, &dest).unwrap(), files.len());
        for (name, data) in files {
            assert_eq!(fs::read(dest.join(name)).unwrap(), *data, "{name}");
        }
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn rejects_unsafe_paths() {
        for p in [
            "", "../x", "mingit/../../x", "mingit/./x", "/mingit/x", "C:/x", "mingit/C:x", "mingit\\..\\x",
            "src/a:b", "mingit//a", "mingit/", "mingit", "other/x", "node.exe/x", "src/x/CON", "bin/nul.mjs",
            "bin/com1", "bin/a.", "bin/a ", "bin/a\u{1}", "bin/a*b", "NODE.EXE",
        ] {
            assert!(validate_rel(p).is_err(), "{p:?} should be rejected");
            let base = temp_base("bad");
            let dest = create_unique_dir(&base).unwrap();
            let (z, sha, len) = encode(&[(p, b"x")]);
            assert!(unpack(&z, &sha, len, &dest).is_err(), "{p:?} should not extract");
            assert_eq!(fs::read_dir(&base).unwrap().count(), 1, "{p:?} escaped");
            fs::remove_dir_all(&base).unwrap();
        }
        for p in ["node.exe", "mingit/cmd/git.exe", "src/providers/git.mjs", "mingit/a b/c.d.txt", "bin/com10"] {
            assert!(validate_rel(p).is_ok(), "{p:?} should be accepted");
        }
    }

    #[test]
    fn rejects_duplicates_and_never_overwrites() {
        let base = temp_base("dup");
        let dest = create_unique_dir(&base).unwrap();
        let (z, sha, len) = encode(&[("bin/a.mjs", b"1"), ("BIN/A.mjs", b"2")]);
        assert!(unpack(&z, &sha, len, &dest).is_err());
        let (z, sha, len) = encode(&[("bin/a.mjs", b"1"), ("bin/A.MJS", b"2")]);
        let dest2 = create_unique_dir(&base).unwrap();
        assert!(unpack(&z, &sha, len, &dest2).unwrap_err().contains("duplicate"));
        // A stale file in the target is never trusted or overwritten.
        let dest3 = create_unique_dir(&base).unwrap();
        fs::create_dir_all(dest3.join("bin")).unwrap();
        fs::write(dest3.join("bin/a.mjs"), b"stale").unwrap();
        let (z, sha, len) = encode(&[("bin/a.mjs", b"fresh")]);
        assert!(unpack(&z, &sha, len, &dest3).is_err());
        assert_eq!(fs::read(dest3.join("bin/a.mjs")).unwrap(), b"stale");
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn rejects_corrupt_or_oversized_payloads() {
        let base = temp_base("corrupt");
        let (z, sha, len) = encode(&[("bin/a.mjs", b"hello")]);
        let mut bad_sha = sha;
        bad_sha[0] ^= 1;
        assert!(unpack(&z, &bad_sha, len, &create_unique_dir(&base).unwrap()).unwrap_err().contains("SHA-256"));
        assert!(unpack(&z, &sha, len - 1, &create_unique_dir(&base).unwrap()).is_err());
        assert!(unpack(&z, &sha, len + 1, &create_unique_dir(&base).unwrap()).is_err());
        assert!(unpack(&z[..z.len() / 2], &sha, len, &create_unique_dir(&base).unwrap()).is_err());
        assert!(unpack(b"not zlib", &sha, len, &create_unique_dir(&base).unwrap()).is_err());
        // A record claiming more data than the stream holds.
        let mut raw = MAGIC.to_vec();
        raw.extend(9u32.to_le_bytes());
        raw.extend(b"bin/a.mjs");
        raw.extend(u64::MAX.to_le_bytes());
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&raw).unwrap();
        let z = enc.finish().unwrap();
        assert!(unpack(&z, &sha, raw.len() as u64, &create_unique_dir(&base).unwrap()).is_err());
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn unique_dirs_and_owned_cleanup() {
        let base = temp_base("unique");
        let a = create_unique_dir(&base).unwrap();
        let b = create_unique_dir(&base).unwrap();
        assert_ne!(a, b);
        fs::create_dir_all(a.join("x/y")).unwrap();
        fs::write(a.join("x/y/f"), b"1").unwrap();
        remove_owned(&a);
        assert!(!a.exists());
        assert!(b.is_dir(), "sibling must survive");
        // Not a directory: left alone.
        let f = base.join("file");
        fs::write(&f, b"keep").unwrap();
        remove_owned(&f);
        assert!(f.is_file());
        fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(not(feature = "standalone"))]
    #[test]
    fn root_requires_feature() {
        assert!(root().is_err());
        cleanup();
    }

    /// Test-only guard: set solely by [`extracts_embedded_runtime_once_and_cleans_up`] on the child
    /// process it spawns, so the body runs there and never in the shared test process.
    #[cfg(feature = "standalone")]
    const ISOLATED_CHILD_ENV: &str = "AF_RUNTIME_TEST_ISOLATED_EXTRACTION_CHILD";

    /// [`cleanup`] closes the process-wide runtime for good, which would break every other test in
    /// this process that needs [`root`] (e.g. the bridge tests). So the parent re-runs only this test
    /// (`--exact`) in a child copy of the test binary with a private `LOCALAPPDATA`, checks that it
    /// really ran and passed, and removes that directory afterwards.
    #[cfg(feature = "standalone")]
    #[test]
    fn extracts_embedded_runtime_once_and_cleans_up() {
        if std::env::var_os(ISOLATED_CHILD_ENV).is_some() {
            return isolated_extraction_body();
        }
        let name = format!("{}::extracts_embedded_runtime_once_and_cleans_up", module_path!());
        // Test names omit the crate name.
        let name = name.split_once("::").map_or(name.as_str(), |(_, rest)| rest).to_owned();
        let base = temp_base("isolated-extraction");
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([name.as_str(), "--exact", "--nocapture", "--test-threads=1"])
            .env(ISOLATED_CHILD_ENV, "1")
            .env("LOCALAPPDATA", &base)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let runtime_dir = base.join("ArtifactFetcher").join("runtime");
        let leftovers: Vec<_> = fs::read_dir(&runtime_dir)
            .map(|d| d.filter_map(|e| e.ok()).map(|e| e.path()).collect())
            .unwrap_or_default();
        remove_owned(&base);
        assert!(out.status.success(), "isolated child failed:\n{stdout}\n{stderr}");
        assert!(
            stdout.contains(&format!("test {name} ... ok")) && stdout.contains("test result: ok. 1 passed"),
            "isolated child did not run exactly this test:\n{stdout}\n{stderr}"
        );
        assert!(leftovers.is_empty(), "child left {leftovers:?}");
        assert!(!base.exists(), "test-owned LOCALAPPDATA not removed");
    }

    #[cfg(feature = "standalone")]
    fn isolated_extraction_body() {
        use std::process::Command;
        let local = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap());
        assert!(local.starts_with(std::env::temp_dir()), "child must use a test-owned LOCALAPPDATA");
        let threads: Vec<_> = (0..4).map(|_| std::thread::spawn(root)).collect();
        let roots: Vec<PathBuf> = threads.into_iter().map(|t| t.join().unwrap().unwrap()).collect();
        let r = &roots[0];
        assert!(roots.iter().all(|x| x == r), "one extraction per process");
        assert!(r.starts_with(&local), "extracted outside the test-owned LOCALAPPDATA");
        for f in ["node.exe", "NODE-LICENSE.txt", "sources.example.json", "bin/fetch-artifact.mjs", "src/validate.mjs"] {
            assert!(r.join(f).is_file(), "{f}");
        }
        let node = Command::new(r.join("node.exe")).arg("--version").output().unwrap();
        assert!(node.status.success() && node.stdout.starts_with(b"v"));
        let git = Command::new(r.join("mingit/cmd/git.exe")).arg("--version").output().unwrap();
        assert!(git.status.success() && git.stdout.starts_with(b"git version"));
        cleanup();
        assert!(!r.exists());
        assert!(root().is_err(), "no re-extraction after cleanup");
    }
}
