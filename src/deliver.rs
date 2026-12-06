//! Put a secret where it is needed: a dotenv file, a cloud provider's secret
//! store, or any command that reads a value on stdin.

use crate::run::{fill, spawn_scrubbed, Output};
use crate::vault::Vault;
use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

pub const TARGETS: &str =
    "dotenv, file, cloudflare, cloudflare-pages, github, vercel, fly, exec";

#[derive(clap::Args, Deserialize, Default, Debug, Clone)]
pub struct Delivery {
    /// Destination: dotenv, file, cloudflare, cloudflare-pages, github,
    /// vercel, fly or exec
    #[arg(long)]
    pub to: String,
    /// Variable name at the destination (defaults to the secret's name)
    #[arg(long = "as", value_name = "VAR")]
    #[serde(default, rename = "as")]
    pub var: Option<String>,
    /// dotenv/file: path to write (dotenv defaults to .env)
    #[arg(long)]
    #[serde(default)]
    pub file: Option<PathBuf>,
    /// cloudflare: Worker name; cloudflare-pages: project name; fly: app
    #[arg(long)]
    #[serde(default)]
    pub project: Option<String>,
    /// cloudflare/github/vercel: environment name
    #[arg(long)]
    #[serde(default)]
    pub environment: Option<String>,
    /// github: owner/repo (defaults to the current repository)
    #[arg(long)]
    #[serde(default)]
    pub repo: Option<String>,
    /// Directory to run the provider CLI in
    #[arg(long)]
    #[serde(default)]
    pub dir: Option<PathBuf>,
    /// exec: command that reads the secret on stdin
    #[arg(last = true)]
    #[serde(default)]
    pub command: Vec<String>,
}

fn dotenv_quote(value: &str) -> String {
    let bare = value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_-.:/+=@,%".contains(&b));
    if bare && !value.is_empty() {
        value.to_string()
    } else if !value.contains('\'') && !value.contains('\n') {
        format!("'{value}'")
    } else {
        let escaped = value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('$', "\\$")
            .replace('\n', "\\n");
        format!("\"{escaped}\"")
    }
}

/// Set `var` in dotenv text, replacing an existing assignment in place.
pub fn dotenv_upsert(existing: &str, var: &str, value: &str) -> (String, bool) {
    let line = format!("{var}={}", dotenv_quote(value));
    let mut replaced = false;
    let mut out: Vec<String> = Vec::new();
    for l in existing.lines() {
        let t = l.trim_start();
        let t = t.strip_prefix("export ").map(str::trim_start).unwrap_or(t);
        let is_var = t
            .strip_prefix(var)
            .is_some_and(|rest| rest.trim_start().starts_with('='));
        if is_var {
            if !replaced {
                out.push(line.clone());
                replaced = true;
            }
        } else {
            out.push(l.to_string());
        }
    }
    if !replaced {
        out.push(line);
    }
    (out.join("\n") + "\n", replaced)
}

fn write_secret_file(path: &Path, data: &[u8]) -> Result<bool> {
    let existed = path.exists();
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Applies to new files only; an existing file keeps its mode.
        opts.mode(0o600);
    }
    use std::io::Write;
    opts.open(path)
        .with_context(|| format!("opening {}", path.display()))?
        .write_all(data)?;
    Ok(existed)
}

/// A warning if `path` is inside a git repository and not ignored.
fn git_warning(path: &Path) -> Option<String> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let status = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["check-ignore", "-q"])
        .arg(path.file_name()?)
        .stderr(std::process::Stdio::null())
        .status()
        .ok()?;
    // 0 = ignored, 1 = not ignored, 128 = not a repository.
    (status.code() == Some(1)).then(|| {
        format!(
            " Warning: {} is not ignored by git; add it to .gitignore before committing.",
            path.display()
        )
    })
}

fn find_program(candidates: &[&str], dir: Option<&Path>) -> Option<PathBuf> {
    let base = dir.map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
    for c in candidates {
        let local = base.join("node_modules").join(".bin").join(c);
        if local.exists() {
            return fs::canonicalize(local).ok();
        }
        if let Some(paths) = std::env::var_os("PATH") {
            for p in std::env::split_paths(&paths) {
                let full = p.join(c);
                if full.is_file() {
                    return Some(full);
                }
            }
        }
    }
    None
}

fn provider(
    vault: &Vault,
    d: &Delivery,
    candidates: &[&str],
    args: Vec<String>,
    stdin: String,
) -> Result<String> {
    let program = find_program(candidates, d.dir.as_deref()).ok_or_else(|| {
        anyhow!(
            "'{}' is not installed or not on PATH. Install it, or use --to exec with your own command.",
            candidates[0]
        )
    })?;
    let mut cmd = Command::new(&program);
    cmd.args(&args);
    if let Some(dir) = &d.dir {
        cmd.current_dir(dir);
    }
    let buf = Arc::new(Mutex::new(Vec::new()));
    let code = spawn_scrubbed(cmd, vault.all()?, Some(stdin.into_bytes()), Output::Capture(buf.clone()))?;
    let out = String::from_utf8_lossy(&buf.lock().unwrap()).trim().to_string();
    if code != 0 {
        bail!("{} {} failed (exit {code}):\n{out}", candidates[0], args.join(" "));
    }
    Ok(out)
}

/// Deliver the secret `name`. Returns a one-line description of what was
/// done; it never contains the value.
pub fn deliver(vault: &Vault, name: &str, d: &Delivery) -> Result<String> {
    let value = vault.require(name)?;
    let var = d.var.clone().unwrap_or_else(|| name.to_string());
    if !crate::vault::valid_name(&var) {
        bail!("invalid variable name '{var}'");
    }
    let opt = |flag: &str, v: &Option<String>| -> Vec<String> {
        v.iter().flat_map(|v| [flag.to_string(), v.clone()]).collect()
    };

    match d.to.as_str() {
        "dotenv" | "env" | ".env" => {
            let path = d.file.clone().unwrap_or_else(|| PathBuf::from(".env"));
            let path = match &d.dir {
                Some(dir) if path.is_relative() => dir.join(path),
                _ => path,
            };
            let existing = match fs::read_to_string(&path) {
                Ok(s) => s,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
                Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
            };
            let (text, replaced) = dotenv_upsert(&existing, &var, &value);
            write_secret_file(&path, text.as_bytes())?;
            Ok(format!(
                "{} {var} in {}.{}",
                if replaced { "Updated" } else { "Added" },
                path.display(),
                git_warning(&path).unwrap_or_default()
            ))
        }
        "file" => {
            let path = d.file.clone().ok_or_else(|| anyhow!("--to file needs --file <path>"))?;
            let mut data = value.into_bytes();
            if !data.ends_with(b"\n") {
                data.push(b'\n');
            }
            let existed = write_secret_file(&path, &data)?;
            Ok(format!(
                "{} {}.{}",
                if existed { "Overwrote" } else { "Wrote" },
                path.display(),
                git_warning(&path).unwrap_or_default()
            ))
        }
        "cloudflare" | "cloudflare-workers" | "wrangler" => {
            let mut args = vec!["secret".to_string(), "put".into(), var.clone()];
            args.extend(opt("--name", &d.project));
            args.extend(opt("--env", &d.environment));
            provider(vault, d, &["wrangler"], args, value)?;
            Ok(format!("Set Cloudflare Worker secret {var}."))
        }
        "cloudflare-pages" => {
            let project = d
                .project
                .clone()
                .ok_or_else(|| anyhow!("--to cloudflare-pages needs --project <name>"))?;
            let args = vec![
                "pages".to_string(),
                "secret".into(),
                "put".into(),
                var.clone(),
                "--project-name".into(),
                project.clone(),
            ];
            provider(vault, d, &["wrangler"], args, value)?;
            Ok(format!("Set Cloudflare Pages secret {var} on {project}."))
        }
        "github" | "gh" => {
            let mut args = vec!["secret".to_string(), "set".into(), var.clone()];
            args.extend(opt("--repo", &d.repo));
            args.extend(opt("--env", &d.environment));
            provider(vault, d, &["gh"], args, value)?;
            Ok(format!("Set GitHub Actions secret {var}."))
        }
        "vercel" => {
            let env = d.environment.clone().unwrap_or_else(|| "production".into());
            let args = vec!["env".to_string(), "add".into(), var.clone(), env.clone()];
            provider(vault, d, &["vercel"], args, value)?;
            Ok(format!("Set Vercel environment variable {var} ({env})."))
        }
        "fly" | "flyctl" => {
            if value.contains('\n') {
                bail!("fly secrets import cannot take multi-line values; use --to exec");
            }
            let mut args = vec!["secrets".to_string(), "import".into()];
            args.extend(opt("--app", &d.project));
            provider(vault, d, &["fly", "flyctl"], args, format!("{var}={value}\n"))?;
            Ok(format!("Set Fly.io secret {var}."))
        }
        "exec" => {
            if d.command.is_empty() {
                bail!("--to exec needs a command after '--' that reads the secret on stdin");
            }
            let mut cmd = Command::new(&d.command[0]);
            for a in &d.command[1..] {
                cmd.arg(fill(vault, a)?);
            }
            if let Some(dir) = &d.dir {
                cmd.current_dir(dir);
            }
            let buf = Arc::new(Mutex::new(Vec::new()));
            let code = spawn_scrubbed(
                cmd,
                vault.all()?,
                Some(value.into_bytes()),
                Output::Capture(buf.clone()),
            )?;
            let out = String::from_utf8_lossy(&buf.lock().unwrap()).trim().to_string();
            if code != 0 {
                bail!("{} failed (exit {code}):\n{out}", d.command[0]);
            }
            Ok(if out.is_empty() {
                format!("Piped {name} to {}.", d.command[0])
            } else {
                format!("Piped {name} to {}. Output:\n{out}", d.command[0])
            })
        }
        other => bail!("unknown destination '{other}'; choose one of: {TARGETS}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::test_vault;

    #[test]
    fn upsert_appends_and_replaces() {
        let (text, replaced) = dotenv_upsert("A=1\n", "KEY", "abc");
        assert_eq!((text.as_str(), replaced), ("A=1\nKEY=abc\n", false));
        let (text, replaced) = dotenv_upsert("A=1\nexport KEY = old\nB=2", "KEY", "new");
        assert_eq!((text.as_str(), replaced), ("A=1\nKEY=new\nB=2\n", true));
        // A longer name sharing the prefix is left alone.
        let (text, _) = dotenv_upsert("KEY_ID=7\n", "KEY", "v");
        assert_eq!(text, "KEY_ID=7\nKEY=v\n");
    }

    #[test]
    fn quoting() {
        assert_eq!(dotenv_quote("sk_live_abc"), "sk_live_abc");
        assert_eq!(dotenv_quote("has space"), "'has space'");
        assert_eq!(dotenv_quote("a'b\nc"), "\"a'b\\nc\"");
    }

    #[cfg(unix)]
    #[test]
    fn dotenv_file_is_private_and_idempotent() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, mut v) = test_vault();
        v.put("API_KEY", "tok_abcdef123456", "m").unwrap();
        let path = dir.path().join("app/.env");
        let d = Delivery { to: "dotenv".into(), file: Some(path.clone()), ..Default::default() };
        let msg = deliver(&v, "API_KEY", &d).unwrap();
        assert!(msg.starts_with("Added API_KEY"), "{msg}");
        assert!(!msg.contains("tok_abcdef123456"));
        let msg = deliver(&v, "API_KEY", &d).unwrap();
        assert!(msg.starts_with("Updated API_KEY"), "{msg}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "API_KEY=tok_abcdef123456\n");
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn exec_pipes_value_and_scrubs_output() {
        let (_dir, mut v) = test_vault();
        v.put("API_KEY", "tok_abcdef123456", "m").unwrap();
        let d = Delivery {
            to: "exec".into(),
            command: vec!["sh".into(), "-c".into(), "echo read: $(cat)".into()],
            ..Default::default()
        };
        let msg = deliver(&v, "API_KEY", &d).unwrap();
        assert!(msg.contains("read: {{tightlip:API_KEY}}"), "{msg}");
    }

    #[cfg(unix)]
    #[test]
    fn provider_cli_receives_value_on_stdin() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, mut v) = test_vault();
        v.put("API_KEY", "tok_abcdef123456", "m").unwrap();
        // A stand-in wrangler that records its arguments and stdin.
        let bin = dir.path().join("node_modules/.bin");
        fs::create_dir_all(&bin).unwrap();
        let log = dir.path().join("log");
        fs::write(
            bin.join("wrangler"),
            format!("#!/bin/sh\necho \"$@\" > {0}\ncat >> {0}\n", log.display()),
        )
        .unwrap();
        fs::set_permissions(bin.join("wrangler"), fs::Permissions::from_mode(0o755)).unwrap();
        let d = Delivery {
            to: "cloudflare".into(),
            var: Some("STRIPE_KEY".into()),
            project: Some("my-worker".into()),
            dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        let msg = deliver(&v, "API_KEY", &d).unwrap();
        assert_eq!(msg, "Set Cloudflare Worker secret STRIPE_KEY.");
        assert_eq!(
            fs::read_to_string(log).unwrap(),
            "secret put STRIPE_KEY --name my-worker\ntok_abcdef123456"
        );
    }

    #[test]
    fn unknown_target_lists_choices() {
        let (_dir, mut v) = test_vault();
        v.put("K", "tok_abcdef123456", "m").unwrap();
        let d = Delivery { to: "nowhere".into(), ..Default::default() };
        assert!(deliver(&v, "K", &d).unwrap_err().to_string().contains("cloudflare-pages"));
    }
}
