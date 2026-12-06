//! Remove secret values that already reached an agent's transcript or
//! history files. Each occurrence is overwritten in place with `*` of the
//! same length, so files an agent is still appending to stay consistent.

use crate::scrub::Scrubber;
use crate::vault::Vault;
use anyhow::Result;
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const MAX_FILE: u64 = 512 * 1024 * 1024;
const EXTENSIONS: &[&str] = &["jsonl", "json", "md", "log", "txt", "history"];

/// Overwrite secrets in one file. Returns the number of occurrences removed.
pub fn sweep_file(scrubber: &Scrubber, path: &Path) -> Result<usize> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return Ok(0);
    }
    let data = fs::read(path)?;
    let ranges = scrubber.ranges(&data);
    if ranges.is_empty() {
        return Ok(0);
    }
    let mut f = fs::OpenOptions::new().write(true).open(path)?;
    for (start, end) in &ranges {
        f.seek(SeekFrom::Start(*start as u64))?;
        f.write_all(&vec![b'*'; end - start])?;
    }
    Ok(ranges.len())
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let path = e.path();
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() {
            if depth > 0 {
                walk(&path, depth - 1, out);
            }
        } else if ft.is_file() {
            let ext = path.extension().and_then(|x| x.to_str()).unwrap_or("");
            let name = path.file_name().and_then(|x| x.to_str()).unwrap_or("");
            if EXTENSIONS.contains(&ext) || name.starts_with(".aider.") {
                out.push(path);
            }
        }
    }
}

/// Places the supported agents keep prompts and transcripts.
pub fn default_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(home) = dirs::home_dir() {
        for rel in [
            ".claude/projects",
            ".claude/history.jsonl",
            ".codex/history.jsonl",
            ".codex/sessions",
            ".gemini/tmp",
            ".grok/sessions",
        ] {
            v.push(home.join(rel));
        }
    }
    v.push(PathBuf::from(".aider.chat.history.md"));
    v.push(PathBuf::from(".aider.input.history"));
    v
}

pub fn sweep_paths(vault: &Vault, paths: &[PathBuf]) -> Result<(usize, usize)> {
    let secrets = vault.all()?;
    if secrets.is_empty() {
        return Ok((0, 0));
    }
    let scrubber = Scrubber::new(&secrets);
    let mut files = Vec::new();
    for p in paths {
        if p.is_dir() {
            walk(p, 6, &mut files);
        } else if p.is_file() {
            files.push(p.clone());
        }
    }
    // Never touch the vault's own files, wherever the caller pointed us.
    let own = fs::canonicalize(vault.dir()).unwrap_or_else(|_| vault.dir().to_path_buf());
    files.retain(|f| !fs::canonicalize(f).unwrap_or_else(|_| f.clone()).starts_with(&own));
    let (mut hits, mut touched) = (0, 0);
    for f in files {
        // Files can vanish or be unreadable mid-scan; skip those.
        if let Ok(n) = sweep_file(&scrubber, &f) {
            if n > 0 {
                hits += n;
                touched += 1;
            }
        }
    }
    Ok((hits, touched))
}

pub fn sweep(vault: &Vault, paths: &[PathBuf]) -> Result<String> {
    let defaults;
    let paths = if paths.is_empty() {
        defaults = default_paths();
        &defaults
    } else {
        paths
    };
    let (hits, files) = sweep_paths(vault, paths)?;
    Ok(if hits == 0 {
        "No stored secret values found in transcript or history files.".to_string()
    } else {
        format!("Overwrote {hits} occurrence(s) of stored secrets in {files} file(s).")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::test_vault;

    #[test]
    fn overwrites_in_place_keeping_length_and_json() {
        let (vault_dir, mut v) = test_vault();
        v.put("K", "tok_abc\"def123456", "m").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("session.jsonl");
        let line = serde_json::json!({"prompt": "use tok_abc\"def123456 now"}).to_string();
        fs::write(&log, format!("{line}\n{{\"other\":1}}\n")).unwrap();
        let before = fs::metadata(&log).unwrap().len();

        let (hits, files) = sweep_paths(&v, &[dir.path().to_path_buf()]).unwrap();
        assert_eq!((hits, files), (1, 1));
        let after = fs::read_to_string(&log).unwrap();
        assert_eq!(after.len() as u64, before);
        assert!(!after.contains("tok_abc"));
        for l in after.lines() {
            serde_json::from_str::<serde_json::Value>(l).unwrap();
        }
        // Pointing the sweep at the vault itself must not destroy it.
        assert_eq!(sweep_paths(&v, &[vault_dir.path().to_path_buf()]).unwrap(), (0, 0));
        assert_eq!(v.get("K").unwrap().unwrap(), "tok_abc\"def123456");
    }
}
