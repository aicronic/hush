//! Secret storage. Values live in the OS keychain when one is available and
//! in a 0600 file otherwise; an index file records the names.

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const SERVICE: &str = "tightlip";

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    Keyring,
    File,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Entry {
    pub kind: String,
    pub created: u64,
}

#[derive(Serialize, Deserialize, Debug)]
struct Index {
    backend: Backend,
    #[serde(default)]
    secrets: BTreeMap<String, Entry>,
}

pub struct Vault {
    home: PathBuf,
    index: Index,
}

pub fn home() -> PathBuf {
    if let Some(h) = std::env::var_os("TIGHTLIP_HOME") {
        return PathBuf::from(h);
    }
    dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join("tightlip")
}

pub fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && name.len() <= 64
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        use std::io::Write;
        let mut f = opts.open(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
        f.write_all(data)?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

fn keyring_works() -> bool {
    let probe = || -> keyring::Result<()> {
        let e = keyring::Entry::new(SERVICE, "__probe__")?;
        e.set_password("ok")?;
        let ok = e.get_password()? == "ok";
        let _ = e.delete_credential();
        if ok {
            Ok(())
        } else {
            Err(keyring::Error::NoEntry)
        }
    };
    probe().is_ok()
}

impl Vault {
    pub fn open() -> Result<Vault> {
        let home = home();
        fs::create_dir_all(&home).with_context(|| format!("creating {}", home.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&home, fs::Permissions::from_mode(0o700));
        }
        let path = home.join("index.json");
        let index = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("{} is corrupt", path.display()))?,
            Err(_) => {
                let backend = match std::env::var("TIGHTLIP_BACKEND").ok().as_deref() {
                    Some("file") => Backend::File,
                    Some("keyring") => Backend::Keyring,
                    Some(other) => bail!("TIGHTLIP_BACKEND must be 'keyring' or 'file', not '{other}'"),
                    None if keyring_works() => Backend::Keyring,
                    None => {
                        eprintln!(
                            "tightlip: no OS keychain available; storing secrets in {} (mode 0600)",
                            home.join("secrets.json").display()
                        );
                        Backend::File
                    }
                };
                let index = Index { backend, secrets: BTreeMap::new() };
                write_private(&path, &serde_json::to_vec_pretty(&index)?)?;
                index
            }
        };
        Ok(Vault { home, index })
    }

    /// Directory holding the vault's own files.
    pub fn dir(&self) -> &Path {
        &self.home
    }

    pub fn backend(&self) -> Backend {
        self.index.backend
    }

    pub fn entries(&self) -> &BTreeMap<String, Entry> {
        &self.index.secrets
    }

    fn save_index(&self) -> Result<()> {
        write_private(&self.home.join("index.json"), &serde_json::to_vec_pretty(&self.index)?)
    }

    fn file_path(&self) -> PathBuf {
        self.home.join("secrets.json")
    }

    fn file_load(&self) -> Result<BTreeMap<String, String>> {
        match fs::read(self.file_path()) {
            Ok(b) => Ok(serde_json::from_slice(&b).context("secrets.json is corrupt")?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn get(&self, name: &str) -> Result<Option<String>> {
        if !self.index.secrets.contains_key(name) {
            return Ok(None);
        }
        match self.index.backend {
            Backend::File => Ok(self.file_load()?.remove(name)),
            Backend::Keyring => match keyring::Entry::new(SERVICE, name)?.get_password() {
                Ok(v) => Ok(Some(v)),
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(e) => Err(anyhow!("keychain: {e}")),
            },
        }
    }

    /// Like `get`, but a missing secret is an error naming what is available.
    pub fn require(&self, name: &str) -> Result<String> {
        self.get(name)?.ok_or_else(|| {
            let known: Vec<&str> = self.index.secrets.keys().map(|s| s.as_str()).collect();
            if known.is_empty() {
                anyhow!("no secret named {name}; the vault is empty")
            } else {
                anyhow!("no secret named {name}; available: {}", known.join(", "))
            }
        })
    }

    pub fn put(&mut self, name: &str, value: &str, kind: &str) -> Result<()> {
        if !valid_name(name) {
            bail!("invalid secret name '{name}': use letters, digits and underscores");
        }
        if value.is_empty() {
            bail!("refusing to store an empty secret");
        }
        match self.index.backend {
            Backend::File => {
                let mut all = self.file_load()?;
                all.insert(name.to_string(), value.to_string());
                write_private(&self.file_path(), &serde_json::to_vec(&all)?)?;
            }
            Backend::Keyring => keyring::Entry::new(SERVICE, name)?
                .set_password(value)
                .map_err(|e| anyhow!("keychain: {e}"))?,
        }
        let created = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.index.secrets.insert(name.to_string(), Entry { kind: kind.to_string(), created });
        self.save_index()
    }

    pub fn remove(&mut self, name: &str) -> Result<bool> {
        if self.index.secrets.remove(name).is_none() {
            return Ok(false);
        }
        match self.index.backend {
            Backend::File => {
                let mut all = self.file_load()?;
                all.remove(name);
                write_private(&self.file_path(), &serde_json::to_vec(&all)?)?;
            }
            Backend::Keyring => {
                let _ = keyring::Entry::new(SERVICE, name)?.delete_credential();
            }
        }
        self.save_index()?;
        Ok(true)
    }

    /// Every stored secret as (name, value).
    pub fn all(&self) -> Result<Vec<(String, String)>> {
        let mut out = Vec::new();
        match self.index.backend {
            Backend::File => {
                let all = self.file_load()?;
                for name in self.index.secrets.keys() {
                    if let Some(v) = all.get(name) {
                        out.push((name.clone(), v.clone()));
                    }
                }
            }
            Backend::Keyring => {
                for name in self.index.secrets.keys() {
                    if let Some(v) = self.get(name)? {
                        out.push((name.clone(), v));
                    }
                }
            }
        }
        Ok(out)
    }

    /// The kind to show for a secret. A secret stored under a generic kind
    /// (typed in by hand, or caught before its format was known) is
    /// recognised by its value.
    pub fn kind_of(&self, name: &str) -> String {
        let stored = self.index.secrets.get(name).map(|e| e.kind.clone()).unwrap_or_default();
        if matches!(stored.as_str(), "manual" | "high-entropy" | "assignment") {
            if let Ok(Some(value)) = self.get(name) {
                if let Some(kind) = crate::detect::classify(&value) {
                    return kind.to_string();
                }
            }
        }
        stored
    }

    /// Store `value` under `suggested` (or a numbered variant if that name
    /// holds something else) and return the name. A value already in the
    /// vault keeps its existing name.
    pub fn intern(&mut self, value: &str, suggested: &str, kind: &str) -> Result<String> {
        let existing = self.all()?;
        if let Some((name, _)) = existing.iter().find(|(_, v)| v == value) {
            return Ok(name.clone());
        }
        let base = if valid_name(suggested) { suggested } else { "SECRET" };
        let mut name = base.to_string();
        let mut n = 2;
        while self.index.secrets.contains_key(&name) {
            name = format!("{base}_{n}");
            n += 1;
        }
        self.put(&name, value, kind)?;
        Ok(name)
    }
}

pub fn placeholder(name: &str) -> String {
    format!("{{{{tightlip:{name}}}}}")
}

pub fn placeholder_re() -> &'static regex::Regex {
    static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    R.get_or_init(|| regex::Regex::new(r"\{\{tightlip:([A-Za-z_][A-Za-z0-9_]*)\}\}").unwrap())
}

/// Replace every detected secret in `text` with its placeholder, storing new
/// ones in the vault. Returns the rewritten text and the names used.
pub fn capture(
    vault: &mut Vault,
    text: &str,
    mode: crate::detect::Mode,
) -> Result<(String, Vec<String>)> {
    let findings = crate::detect::find(text, mode);
    if findings.is_empty() {
        return Ok((text.to_string(), Vec::new()));
    }
    let mut out = String::with_capacity(text.len());
    let mut names = Vec::new();
    let mut pos = 0;
    for f in findings {
        let name = vault.intern(&text[f.start..f.end], &f.name, f.kind)?;
        out.push_str(&text[pos..f.start]);
        out.push_str(&placeholder(&name));
        pos = f.end;
        if !names.contains(&name) {
            names.push(name);
        }
    }
    out.push_str(&text[pos..]);
    Ok((out, names))
}

/// Replace secrets in `text`: values already in the vault first, then newly
/// detected ones, which are stored. Returns the text and the names involved.
pub fn redact_text(
    vault: &mut Vault,
    text: &str,
    mode: crate::detect::Mode,
) -> Result<(String, Vec<String>)> {
    let secrets = vault.all()?;
    let scrubber = crate::scrub::Scrubber::new(&secrets);
    let mut names: Vec<String> = Vec::new();
    let known = if scrubber.contains_secret(text) {
        let out = scrubber.scrub(text);
        for c in placeholder_re().captures_iter(&out) {
            if !text.contains(&c[0]) && !names.contains(&c[1].to_string()) {
                names.push(c[1].to_string());
            }
        }
        out
    } else {
        text.to_string()
    };
    let (out, new) = capture(vault, &known, mode)?;
    for n in new {
        if !names.contains(&n) {
            names.push(n);
        }
    }
    Ok((out, names))
}

#[cfg(test)]
pub(crate) fn test_vault() -> (tempfile::TempDir, Vault) {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("index.json"), r#"{"backend":"file","secrets":{}}"#).unwrap();
    let vault = Vault {
        home: dir.path().to_path_buf(),
        index: Index { backend: Backend::File, secrets: BTreeMap::new() },
    };
    (dir, vault)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::Mode;

    #[test]
    fn round_trip_and_remove() {
        let (_d, mut v) = test_vault();
        v.put("API_KEY", "s3cret-value", "manual").unwrap();
        assert_eq!(v.get("API_KEY").unwrap().as_deref(), Some("s3cret-value"));
        assert!(v.remove("API_KEY").unwrap());
        assert_eq!(v.get("API_KEY").unwrap(), None);
        assert!(v.require("API_KEY").is_err());
    }

    #[test]
    fn intern_dedupes_values_and_numbers_names() {
        let (_d, mut v) = test_vault();
        assert_eq!(v.intern("aaa", "KEY", "x").unwrap(), "KEY");
        assert_eq!(v.intern("aaa", "OTHER", "x").unwrap(), "KEY");
        assert_eq!(v.intern("bbb", "KEY", "x").unwrap(), "KEY_2");
    }

    #[test]
    fn capture_rewrites_text() {
        let (_d, mut v) = test_vault();
        let key = format!("sk_live_{}", "a1B2c3D4e5F6g7H8i9J0k1L2");
        let (text, names) = capture(&mut v, &format!("set {key} please"), Mode::Paste).unwrap();
        assert_eq!(text, "set {{tightlip:STRIPE_SECRET_KEY}} please");
        assert_eq!(names, vec!["STRIPE_SECRET_KEY"]);
        assert_eq!(v.get("STRIPE_SECRET_KEY").unwrap().unwrap(), key);
    }

    #[test]
    fn rejects_bad_names() {
        let (_d, mut v) = test_vault();
        assert!(v.put("bad name", "x", "m").is_err());
        assert!(v.put("1ABC", "x", "m").is_err());
    }
}
