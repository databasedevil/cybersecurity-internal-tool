//! Build script. Without the `standalone` feature it does nothing.
//!
//! With `--features standalone` (Windows x64 only) it packs a single compressed payload into `OUT_DIR`
//! that `src/runtime.rs` embeds and extracts at run time:
//!
//! | payload path            | source                                                   |
//! |-------------------------|----------------------------------------------------------|
//! | `node.exe`              | `$FETCHER_NODE_EXE` (absolute path, pinned SHA-256)      |
//! | `NODE-LICENSE.txt`      | `$FETCHER_BUNDLE_DIR/NODE-LICENSE.txt` (pinned SHA-256)  |
//! | `mingit/**`             | every file of `$FETCHER_BUNDLE_DIR/mingit.zip` (pinned)  |
//! | `sources.example.json`  | repository root                                          |
//! | `bin/*.mjs`             | repository `bin/`                                        |
//! | `src/**/*.mjs`          | repository `src/`                                        |
//!
//! Payload format (zlib-compressed as a whole): the 8-byte magic, then records of
//! `u32 LE path length | UTF-8 path | u64 LE data length | data`, closed by a `u32` zero. Paths use `/`
//! and are validated here and again (independently) at extraction. The SHA-256 and length of the
//! uncompressed stream are written to `standalone_meta.rs` and checked after extraction.

use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=FETCHER_BUNDLE_DIR");
    println!("cargo:rerun-if-env-changed=FETCHER_NODE_EXE");
    if env::var_os("CARGO_FEATURE_STANDALONE").is_none() {
        return;
    }
    #[cfg(feature = "standalone")]
    if let Err(e) = standalone::build() {
        panic!("standalone bundle: {e}");
    }
}

#[cfg(feature = "standalone")]
mod standalone {
    use flate2::{write::ZlibEncoder, Compression};
    use sha2::{Digest, Sha256};
    use std::collections::HashSet;
    use std::env;
    use std::fs::{self, File};
    use std::io::{BufWriter, Cursor, Read, Write};
    use std::path::{Path, PathBuf};

    const NODE_EXE_SHA256: &str = "f5109dc868ec38703ad8f305e0aceece717cb60d4889873f434017af4e96cccb";
    const NODE_LICENSE_SHA256: &str = "8e603aa87c70d36e497004f0dec63111511cb61b7d65ace12e10ea791599286c";
    const MINGIT_ZIP_SHA256: &str = "e9a9cad9be796c049d2bf709aadb728d85615011675b8e0c67548bda66f30d28";
    /// Must match `runtime::MAGIC`.
    const MAGIC: &[u8; 8] = b"AFSTD01\n";
    const MAX_PATH_LEN: usize = 1024;

    pub fn build() -> Result<(), String> {
        let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
        let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
        if os != "windows" || arch != "x86_64" {
            return Err(format!("the standalone feature supports only Windows x86_64 targets, not {os}/{arch}"));
        }
        let bundle = abs_env("FETCHER_BUNDLE_DIR")?;
        let node = abs_env("FETCHER_NODE_EXE")?;
        let repo = PathBuf::from(env::var("CARGO_MANIFEST_DIR").map_err(|e| e.to_string())?)
            .parent()
            .ok_or("crate has no parent directory")?
            .to_path_buf();
        let out = PathBuf::from(env::var("OUT_DIR").map_err(|e| e.to_string())?);

        let mut w = PayloadWriter::create(&out.join("standalone.bin"))?;
        w.add("node.exe", &pinned(&node, NODE_EXE_SHA256)?)?;
        w.add("NODE-LICENSE.txt", &pinned(&bundle.join("NODE-LICENSE.txt"), NODE_LICENSE_SHA256)?)?;
        w.add("sources.example.json", &plain(&repo.join("sources.example.json"))?)?;
        for (rel, path) in mjs_files(&repo.join("bin"), false)? {
            w.add(&format!("bin/{rel}"), &plain(&path)?)?;
        }
        for (rel, path) in mjs_files(&repo.join("src"), true)? {
            w.add(&format!("src/{rel}"), &plain(&path)?)?;
        }
        let zip = pinned(&bundle.join("mingit.zip"), MINGIT_ZIP_SHA256)?;
        add_mingit(&mut w, zip)?;
        for required in ["mingit/cmd/git.exe", "bin/fetch-artifact.mjs", "src/validate.mjs"] {
            if !w.seen.contains(&required.to_ascii_lowercase()) {
                return Err(format!("payload is missing {required}"));
            }
        }
        let (digest, len, count) = w.finish()?;
        let hex: Vec<String> = digest.iter().map(|b| format!("0x{b:02x}")).collect();
        fs::write(
            out.join("standalone_meta.rs"),
            format!(
                "/// SHA-256 of the uncompressed payload stream.\npub const PAYLOAD_SHA256: [u8; 32] = [{}];\n\
                 /// Length in bytes of the uncompressed payload stream.\npub const PAYLOAD_LEN: u64 = {len};\n\
                 /// Number of files in the payload.\npub const PAYLOAD_FILES: usize = {count};\n",
                hex.join(", ")
            ),
        )
        .map_err(|e| format!("write standalone_meta.rs: {e}"))?;
        Ok(())
    }

    fn abs_env(name: &str) -> Result<PathBuf, String> {
        let v = env::var_os(name).ok_or_else(|| format!("{name} must be set for the standalone feature"))?;
        let p = PathBuf::from(v);
        if !p.is_absolute() {
            return Err(format!("{name} must be an absolute path, got {}", p.display()));
        }
        Ok(p)
    }

    /// Reads a regular (non-symlink) file and registers it as a rerun input.
    fn plain(path: &Path) -> Result<Vec<u8>, String> {
        println!("cargo:rerun-if-changed={}", path.display());
        let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!("{} is not a regular file", path.display()));
        }
        fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))
    }

    /// Reads a file and refuses it unless its SHA-256 matches the pinned value.
    fn pinned(path: &Path, sha256: &str) -> Result<Vec<u8>, String> {
        let data = plain(path)?;
        let got: String = Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect();
        if !got.eq_ignore_ascii_case(sha256) {
            return Err(format!("{}: SHA-256 {got} does not match pinned {sha256}", path.display()));
        }
        Ok(data)
    }

    /// `.mjs` files under `dir` (recursively if asked), as sorted (`/`-relative path, absolute path).
    fn mjs_files(dir: &Path, recursive: bool) -> Result<Vec<(String, PathBuf)>, String> {
        println!("cargo:rerun-if-changed={}", dir.display());
        let mut out = Vec::new();
        let mut stack = vec![(String::new(), dir.to_path_buf())];
        while let Some((prefix, d)) = stack.pop() {
            let entries = fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))?;
            for entry in entries {
                let entry = entry.map_err(|e| e.to_string())?;
                let name = entry
                    .file_name()
                    .into_string()
                    .map_err(|n| format!("non-UTF-8 file name {n:?} in {}", d.display()))?;
                let ft = entry.file_type().map_err(|e| e.to_string())?;
                let rel = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
                if ft.is_symlink() {
                    return Err(format!("refusing symlink {}", entry.path().display()));
                } else if ft.is_dir() {
                    if recursive {
                        println!("cargo:rerun-if-changed={}", entry.path().display());
                        stack.push((rel, entry.path()));
                    }
                } else if ft.is_file() && name.ends_with(".mjs") {
                    out.push((rel, entry.path()));
                }
            }
        }
        out.sort();
        Ok(out)
    }

    fn add_mingit(w: &mut PayloadWriter, zip: Vec<u8>) -> Result<(), String> {
        let mut archive = zip::ZipArchive::new(Cursor::new(zip)).map_err(|e| format!("mingit.zip: {e}"))?;
        for i in 0..archive.len() {
            let mut entry = archive.by_index(i).map_err(|e| format!("mingit.zip entry {i}: {e}"))?;
            if entry.is_dir() {
                continue;
            }
            if entry.is_symlink() || !entry.is_file() {
                return Err(format!("mingit.zip: refusing non-regular entry {}", entry.name()));
            }
            let raw = entry.name().to_string();
            let enclosed = entry
                .enclosed_name()
                .ok_or_else(|| format!("mingit.zip: unsafe entry name {raw:?}"))?;
            let mut parts = Vec::new();
            for c in enclosed.components() {
                match c {
                    std::path::Component::Normal(s) => {
                        parts.push(s.to_str().ok_or_else(|| format!("mingit.zip: non-UTF-8 name {raw:?}"))?)
                    }
                    _ => return Err(format!("mingit.zip: unsafe entry name {raw:?}")),
                }
            }
            let mut data = Vec::with_capacity(entry.size().min(1 << 30) as usize);
            entry.read_to_end(&mut data).map_err(|e| format!("mingit.zip {raw}: {e}"))?;
            w.add(&format!("mingit/{}", parts.join("/")), &data)?;
        }
        Ok(())
    }

    struct PayloadWriter {
        enc: ZlibEncoder<BufWriter<File>>,
        hasher: Sha256,
        len: u64,
        seen: HashSet<String>,
    }

    impl PayloadWriter {
        fn create(path: &Path) -> Result<Self, String> {
            let f = File::create(path).map_err(|e| format!("create {}: {e}", path.display()))?;
            let mut w = PayloadWriter {
                enc: ZlibEncoder::new(BufWriter::new(f), Compression::default()),
                hasher: Sha256::new(),
                len: 0,
                seen: HashSet::new(),
            };
            w.put(MAGIC)?;
            Ok(w)
        }

        fn put(&mut self, bytes: &[u8]) -> Result<(), String> {
            self.hasher.update(bytes);
            self.len += bytes.len() as u64;
            self.enc.write_all(bytes).map_err(|e| format!("write payload: {e}"))
        }

        fn add(&mut self, path: &str, data: &[u8]) -> Result<(), String> {
            check_path(path)?;
            if !self.seen.insert(path.to_ascii_lowercase()) {
                return Err(format!("duplicate payload path {path}"));
            }
            self.put(&(path.len() as u32).to_le_bytes())?;
            self.put(path.as_bytes())?;
            self.put(&(data.len() as u64).to_le_bytes())?;
            self.put(data)
        }

        fn finish(mut self) -> Result<([u8; 32], u64, usize), String> {
            self.put(&0u32.to_le_bytes())?;
            let mut inner = self.enc.finish().map_err(|e| format!("compress payload: {e}"))?;
            inner.flush().map_err(|e| format!("write payload: {e}"))?;
            Ok((self.hasher.finalize().into(), self.len, self.seen.len()))
        }
    }

    /// Same rules as `runtime::validate_rel` (kept independent on purpose).
    fn check_path(path: &str) -> Result<(), String> {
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
}
