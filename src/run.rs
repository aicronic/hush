//! Run a command with secrets filled in and its output scrubbed.

use crate::scrub::Scrubber;
use crate::vault::{placeholder_re, Vault};
use anyhow::{bail, Context, Result};
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

/// Characters that mean the same thing in every shell quoting context.
fn shell_inert(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.:/+=@,%".contains(&b))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Quoting {
    None,
    Single,
    Double,
}

/// Advance the shell quoting state across `text`.
fn shell_quoting(mut state: Quoting, text: &str) -> Quoting {
    let mut chars = text.chars().peekable();
    let mut word_start = true;
    while let Some(c) = chars.next() {
        match state {
            Quoting::None => match c {
                '\\' => {
                    chars.next();
                }
                '\'' => state = Quoting::Single,
                '"' => state = Quoting::Double,
                '#' if word_start => {
                    // A comment runs to the end of the line; quotes in it
                    // do not count.
                    for n in chars.by_ref() {
                        if n == '\n' {
                            break;
                        }
                    }
                }
                _ => {}
            },
            Quoting::Single => {
                if c == '\'' {
                    state = Quoting::None;
                }
            }
            Quoting::Double => match c {
                '\\' => {
                    chars.next();
                }
                '"' => state = Quoting::None,
                _ => {}
            },
        }
        word_start = c.is_whitespace() || c == ';';
    }
    state
}

/// Names of all placeholders in `text`, in order of first appearance.
pub fn placeholders_in(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    for c in placeholder_re().captures_iter(text) {
        let n = c[1].to_string();
        if !names.contains(&n) {
            names.push(n);
        }
    }
    names
}

/// Replace placeholders with the literal secret values.
pub fn fill(vault: &Vault, text: &str) -> Result<String> {
    let mut out = String::with_capacity(text.len());
    let mut pos = 0;
    for c in placeholder_re().captures_iter(text) {
        let m = c.get(0).unwrap();
        out.push_str(&text[pos..m.start()]);
        out.push_str(&vault.require(&c[1])?);
        pos = m.end();
    }
    out.push_str(&text[pos..]);
    Ok(out)
}

/// Where a child's output goes after scrubbing.
pub enum Output {
    /// Our own stdout and stderr.
    Inherit,
    /// One combined buffer.
    Capture(Arc<Mutex<Vec<u8>>>),
}

fn pump<R: Read + Send + 'static>(
    mut src: R,
    secrets: Arc<Vec<(String, String)>>,
    mut sink: Box<dyn Write + Send>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut scrubber = Scrubber::new(&secrets);
        let mut buf = [0u8; 8192];
        loop {
            match src.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let clean = scrubber.feed(&buf[..n]);
                    if sink.write_all(&clean).is_err() {
                        return;
                    }
                    let _ = sink.flush();
                }
            }
        }
        let _ = sink.write_all(&scrubber.finish());
        let _ = sink.flush();
    })
}

struct Shared(Arc<Mutex<Vec<u8>>>);
impl Write for Shared {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Spawn `cmd`, scrub everything it prints, and return its exit code.
/// `stdin_data`, when given, is written to the child's stdin and then closed.
pub fn spawn_scrubbed(
    mut cmd: Command,
    secrets: Vec<(String, String)>,
    stdin_data: Option<Vec<u8>>,
    output: Output,
) -> Result<i32> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let program = cmd.get_program().to_string_lossy().into_owned();
    // "Text file busy": the program was written a moment ago and another
    // process still holds it open. That clears by itself, so try again.
    let mut tries = 0;
    let spawned = loop {
        match cmd.spawn() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 20 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            other => break other,
        }
    };
    let mut child = spawned.with_context(|| format!("could not start '{program}'"))?;
    let secrets = Arc::new(secrets);

    let (out_sink, err_sink): (Box<dyn Write + Send>, Box<dyn Write + Send>) = match &output {
        Output::Inherit => (Box::new(std::io::stdout()), Box::new(std::io::stderr())),
        Output::Capture(buf) => (Box::new(Shared(buf.clone())), Box::new(Shared(buf.clone()))),
    };
    let t_out = pump(child.stdout.take().unwrap(), secrets.clone(), out_sink);
    let t_err = pump(child.stderr.take().unwrap(), secrets.clone(), err_sink);

    if let Some(data) = stdin_data {
        let mut stdin = child.stdin.take().unwrap();
        // The child may exit without reading; that is not our failure.
        let _ = stdin.write_all(&data);
    }

    let status = child.wait()?;
    let _ = t_out.join();
    let _ = t_err.join();

    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return Ok(128 + sig);
        }
    }
    Ok(status.code().unwrap_or(1))
}

/// Build the command for a shell script containing placeholders. The script
/// travels in an environment variable that the shell unsets before running
/// it, so the secret values never appear in any process's argument list.
pub fn script_command(vault: &Vault, script: &str) -> Result<Command> {
    let mut text = String::with_capacity(script.len());
    let mut env: Vec<(String, String)> = Vec::new();
    let mut pos = 0;
    let mut quoting = Quoting::None;
    for c in placeholder_re().captures_iter(script) {
        let m = c.get(0).unwrap();
        let name = &c[1];
        let value = vault.require(name)?;
        text.push_str(&script[pos..m.start()]);
        quoting = shell_quoting(quoting, &script[pos..m.start()]);
        if shell_inert(&value) {
            text.push_str(&value);
        } else {
            // Values with shell metacharacters go through a variable,
            // written so that it expands as one word in this context.
            let var = format!("__TIGHTLIP_{name}");
            text.push_str(&match quoting {
                Quoting::None => format!("\"${{{var}}}\""),
                Quoting::Double => format!("${{{var}}}"),
                Quoting::Single => format!("'\"${{{var}}}\"'"),
            });
            if !env.iter().any(|(k, _)| k == &var) {
                env.push((var, value));
            }
        }
        pos = m.end();
    }
    text.push_str(&script[pos..]);

    #[cfg(unix)]
    let mut cmd = {
        let shell = if std::path::Path::new("/bin/bash").exists() { "/bin/bash" } else { "/bin/sh" };
        let mut cmd = Command::new(shell);
        cmd.arg("-c").arg(r#"__s=$__TIGHTLIP_SCRIPT; unset __TIGHTLIP_SCRIPT; eval "$__s""#);
        cmd.env("__TIGHTLIP_SCRIPT", text);
        cmd
    };
    #[cfg(not(unix))]
    let mut cmd = {
        let mut cmd = Command::new("cmd");
        cmd.arg("/C").arg(text);
        cmd
    };
    for (k, v) in env {
        cmd.env(k, v);
    }
    Ok(cmd)
}

pub struct RunOpts {
    /// `NAME` or `ENVVAR=NAME`: expose a secret as an environment variable.
    pub secrets: Vec<String>,
    /// Treat the command as one shell script.
    pub script: bool,
    pub command: Vec<String>,
}

pub fn build(vault: &Vault, opts: &RunOpts) -> Result<Command> {
    if opts.command.is_empty() {
        bail!("no command given; usage: tightlip run [-s NAME] -- <command>");
    }
    let mut cmd = if opts.script {
        script_command(vault, &opts.command.join(" "))?
    } else {
        let mut cmd = Command::new(fill(vault, &opts.command[0])?);
        for arg in &opts.command[1..] {
            cmd.arg(fill(vault, arg)?);
        }
        cmd
    };
    for spec in &opts.secrets {
        let (var, name) = spec.split_once('=').unwrap_or((spec, spec));
        cmd.env(var, vault.require(name)?);
    }
    Ok(cmd)
}

pub fn run(vault: &Vault, opts: &RunOpts) -> Result<i32> {
    let cmd = build(vault, opts)?;
    spawn_scrubbed(cmd, vault.all()?, None, Output::Inherit)
}

/// Run and return (exit code, scrubbed combined output).
#[cfg(all(test, unix))]
pub fn run_captured(vault: &Vault, opts: &RunOpts) -> Result<(i32, String)> {
    let mut cmd = build(vault, opts)?;
    cmd.stdin(Stdio::null());
    let buf = Arc::new(Mutex::new(Vec::new()));
    let code = spawn_scrubbed(cmd, vault.all()?, None, Output::Capture(buf.clone()))?;
    let out = String::from_utf8_lossy(&buf.lock().unwrap()).into_owned();
    Ok((code, out))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::vault::test_vault;

    fn opts(script: bool, secrets: &[&str], command: &[&str]) -> RunOpts {
        RunOpts {
            secrets: secrets.iter().map(|s| s.to_string()).collect(),
            script,
            command: command.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn env_injection_and_output_scrub() {
        let (_d, mut v) = test_vault();
        v.put("API_KEY", "tok_abcdef123456", "m").unwrap();
        let (code, out) =
            run_captured(&v, &opts(false, &["API_KEY"], &["sh", "-c", "echo got=$API_KEY"])).unwrap();
        assert_eq!(code, 0);
        assert_eq!(out, "got={{tightlip:API_KEY}}\n");
    }

    #[test]
    fn env_rename() {
        let (_d, mut v) = test_vault();
        v.put("API_KEY", "tok_abcdef123456", "m").unwrap();
        let (_, out) = run_captured(
            &v,
            &opts(false, &["OTHER=API_KEY"], &["sh", "-c", "test \"$OTHER\" = tok_abcdef123456 && echo yes"]),
        )
        .unwrap();
        assert_eq!(out, "yes\n");
    }

    #[test]
    fn script_placeholders_in_every_quoting_context() {
        let (_d, mut v) = test_vault();
        v.put("K", "tok_abcdef123456", "m").unwrap();
        let script = r#"test {{tightlip:K}} = tok_abcdef123456 && test "x{{tightlip:K}}" = xtok_abcdef123456 && test 'x{{tightlip:K}}' = xtok_abcdef123456 && echo ok"#;
        let (code, out) = run_captured(&v, &opts(true, &[], &[script])).unwrap();
        assert_eq!((code, out.as_str()), (0, "ok\n"));
    }

    #[test]
    fn script_value_with_metacharacters() {
        let (_d, mut v) = test_vault();
        v.put("PW", "p@ss w'ord$(id)\"x", "m").unwrap();
        // Unquoted, double-quoted, single-quoted, and after a comment
        // containing an apostrophe.
        let script = r#"printf '%s' "{{tightlip:PW}}" | wc -c; printf '%s' {{tightlip:PW}} | wc -c
printf '%s' 'a{{tightlip:PW}}b' | wc -c # don't trip
printf '%s' "\"{{tightlip:PW}}" | wc -c"#;
        let (code, out) = run_captured(&v, &opts(true, &[], &[script])).unwrap();
        assert_eq!(code, 0);
        let counts: Vec<&str> = out.split_whitespace().collect();
        assert_eq!(counts, vec!["17", "17", "19", "18"]);
    }

    #[test]
    fn script_is_not_inherited_by_children() {
        let (_d, mut v) = test_vault();
        v.put("K", "tok_abcdef123456", "m").unwrap();
        let (_, out) =
            run_captured(&v, &opts(true, &[], &["true {{tightlip:K}}; env | grep -c TIGHTLIP_SCRIPT"])).unwrap();
        assert_eq!(out.trim(), "0");
    }

    #[test]
    fn exit_code_and_unknown_secret() {
        let (_d, v) = test_vault();
        let (code, _) = run_captured(&v, &opts(false, &[], &["sh", "-c", "exit 7"])).unwrap();
        assert_eq!(code, 7);
        let err = run_captured(&v, &opts(true, &[], &["echo {{tightlip:NOPE}}"])).unwrap_err();
        assert!(err.to_string().contains("no secret named NOPE"));
    }
}
