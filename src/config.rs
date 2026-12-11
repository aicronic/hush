//! User settings: a small JSON file in the data directory, edited with
//! `tightlip config` and asked about the first time `tightlip install` runs.

use crate::detect::Mode;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct Config {
    /// Treat long random-looking strings with no label as secrets.
    pub guess: bool,
    /// Claude Code asks before running a command that uses a secret.
    pub confirm: bool,
    /// Store and hide keys the agent comes across in files and command output.
    pub capture_output: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config { guess: true, confirm: true, capture_output: true }
    }
}

struct Setting {
    key: &'static str,
    question: &'static str,
    detail: &'static str,
    get: fn(&Config) -> bool,
    set: fn(&mut Config, bool),
}

const SETTINGS: &[Setting] = &[
    Setting {
        key: "guess",
        question: "Guess at secrets tightlip does not recognise?",
        detail: "Keys in known formats (Stripe, GitHub, Cloudflare and so on) and values labelled\nlike `password = ...` are always caught. With guessing on, any long random-looking\nstring is hidden too. That catches unusual keys, but it also hides harmless IDs,\nfor example inside a link, and the agent then cannot open that link.",
        get: |c| c.guess,
        set: |c, v| c.guess = v,
    },
    Setting {
        key: "confirm",
        question: "Ask before a command uses a secret? (Claude Code only)",
        detail: "On: you approve each command that uses a stored secret. Off: such commands run\nlike any other command.",
        get: |c| c.confirm,
        set: |c, v| c.confirm = v,
    },
    Setting {
        key: "capture-output",
        question: "Hide keys the agent comes across while working?",
        detail: "On: a key in a known format that shows up in a file or in command output is\nstored and hidden from the model. Off: only secrets you gave tightlip are hidden.",
        get: |c| c.capture_output,
        set: |c, v| c.capture_output = v,
    },
];

pub fn path() -> PathBuf {
    crate::vault::home().join("config.json")
}

fn read(path: &Path) -> Result<Option<Config>> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text)
            .map(Some)
            .with_context(|| format!("{} is not valid", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

fn write(path: &Path, config: &Config) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let text = serde_json::to_string_pretty(config)? + "\n";
    std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))
}

fn parse_bool(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "on" | "yes" | "y" | "true" | "1" | "ask" => Some(true),
        "off" | "no" | "n" | "false" | "0" | "allow" => Some(false),
        _ => None,
    }
}

/// Environment variables win over the file, for one-off runs.
fn apply_env(mut config: Config) -> Config {
    let var = |name: &str| std::env::var(name).ok().and_then(|v| parse_bool(&v));
    if let Some(v) = var("TIGHTLIP_GUESS") {
        config.guess = v;
    }
    if let Some(v) = var("TIGHTLIP_PERMISSION") {
        config.confirm = v;
    }
    if let Some(v) = var("TIGHTLIP_CAPTURE_OUTPUT") {
        config.capture_output = v;
    }
    config
}

/// The settings in effect. A missing or unreadable file means the defaults,
/// which are the protective choices; `tightlip config` reports a broken file.
#[cfg(not(test))]
pub fn load() -> Config {
    apply_env(read(&path()).ok().flatten().unwrap_or_default())
}

#[cfg(test)]
thread_local! {
    pub static TEST: std::cell::Cell<Config> = std::cell::Cell::new(Config::default());
}

/// Tests never read the developer's own settings.
#[cfg(test)]
pub fn load() -> Config {
    TEST.with(|c| c.get())
}

/// Detection mode for text the user typed or pasted.
pub fn paste_mode() -> Mode {
    if load().guess {
        Mode::Paste
    } else {
        Mode::Labelled
    }
}

fn on_off(v: bool) -> &'static str {
    if v {
        "on"
    } else {
        "off"
    }
}

fn find_setting(key: &str) -> Result<&'static Setting> {
    let wanted = key.replace('_', "-").to_ascii_lowercase();
    SETTINGS.iter().find(|s| s.key == wanted).ok_or_else(|| {
        let keys: Vec<&str> = SETTINGS.iter().map(|s| s.key).collect();
        anyhow::anyhow!("no setting named '{key}'. Settings: {}", keys.join(", "))
    })
}

/// Ask each question, keeping the current answer on an empty line.
fn ask(input: &mut impl BufRead, out: &mut impl Write, mut config: Config) -> Result<Config> {
    for (i, s) in SETTINGS.iter().enumerate() {
        writeln!(out, "\n{}. {}\n{}", i + 1, s.question, s.detail)?;
        loop {
            let current = (s.get)(&config);
            write!(out, "{} ", if current { "[Y/n]" } else { "[y/N]" })?;
            out.flush()?;
            let mut line = String::new();
            if input.read_line(&mut line)? == 0 || line.trim().is_empty() {
                break;
            }
            match parse_bool(&line) {
                Some(v) => {
                    (s.set)(&mut config, v);
                    break;
                }
                None => writeln!(out, "Please answer y or n.")?,
            }
        }
    }
    Ok(config)
}

/// Turning guessing off does not forget what was already guessed: those
/// values stay stored and hidden until the user removes them.
fn mention_guesses(config: &Config) {
    if config.guess {
        return;
    }
    let Ok(vault) = crate::vault::Vault::open() else { return };
    let guessed: Vec<&str> = vault
        .entries()
        .iter()
        .filter(|(_, e)| e.kind == "high-entropy")
        .map(|(n, _)| n.as_str())
        .collect();
    if !guessed.is_empty() {
        println!(
            "Earlier guesses are still stored and hidden: {}. Remove any that are not secrets with `tightlip rm NAME`.",
            guessed.join(", ")
        );
    }
}

fn interactive(intro: &str) -> Result<()> {
    let current = read(&path()).unwrap_or(None).unwrap_or_default();
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    writeln!(out, "{intro}\nPress Enter to keep the answer in capitals.")?;
    let config = ask(&mut stdin.lock(), &mut out, current)?;
    write(&path(), &config)?;
    writeln!(out, "\nSaved. Change these any time with `tightlip config`.\n")?;
    mention_guesses(&config);
    Ok(())
}

/// Run the questions before the first install, when someone is there to answer.
pub fn first_run() -> Result<()> {
    use std::io::IsTerminal;
    if path().exists() || !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Ok(());
    }
    interactive("Three quick choices before tightlip is set up.")
}

fn show(config: &Config) {
    let effective = apply_env(*config);
    for s in SETTINGS {
        let saved = (s.get)(config);
        let now = (s.get)(&effective);
        let note = if saved == now { "" } else { "  (overridden by an environment variable)" };
        println!("{:<16} {:<4} {}{note}", s.key, on_off(now), s.question);
    }
    println!("\nChange one with `tightlip config <setting> on|off`, or run `tightlip config` in a terminal to be asked.");
}

/// `tightlip config [setting [on|off]]`.
pub fn command(key: Option<String>, value: Option<String>, list: bool) -> Result<()> {
    use std::io::IsTerminal;
    let file = path();
    let mut config = read(&file)?.unwrap_or_default();
    match (key, value) {
        (None, _) => {
            if !list && std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
                return interactive("tightlip settings.");
            }
            show(&config);
        }
        (Some(key), None) => {
            let s = find_setting(&key)?;
            println!("{}", on_off((s.get)(&apply_env(config))));
        }
        (Some(key), Some(value)) => {
            let s = find_setting(&key)?;
            let Some(v) = parse_bool(&value) else {
                bail!("'{value}' is not on or off");
            };
            (s.set)(&mut config, v);
            write(&file, &config)?;
            println!("{} is now {}.", s.key, on_off(v));
            mention_guesses(&config);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_fields_take_the_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.json");
        assert_eq!(read(&file).unwrap(), None);
        std::fs::write(&file, r#"{"guess": false}"#).unwrap();
        let c = read(&file).unwrap().unwrap();
        assert_eq!(c, Config { guess: false, confirm: true, capture_output: true });
        write(&file, &c).unwrap();
        assert_eq!(read(&file).unwrap(), Some(c));
        std::fs::write(&file, "{nope").unwrap();
        assert!(read(&file).is_err());
    }

    #[test]
    fn questions_keep_or_change_each_answer() {
        let mut out = Vec::new();
        let answers = b"n\n\nmaybe\noff\n";
        let c = ask(&mut &answers[..], &mut out, Config::default()).unwrap();
        assert_eq!(c, Config { guess: false, confirm: true, capture_output: false });
        let shown = String::from_utf8(out).unwrap();
        assert!(shown.contains("Please answer y or n."));
        assert_eq!(shown.matches("[Y/n]").count(), 4);
    }

    #[test]
    fn input_ending_early_keeps_the_rest() {
        let c = ask(&mut &b"n\n"[..], &mut Vec::new(), Config::default()).unwrap();
        assert_eq!(c, Config { guess: false, confirm: true, capture_output: true });
    }

    #[test]
    fn setting_names_accept_either_separator() {
        assert_eq!(find_setting("capture_output").unwrap().key, "capture-output");
        assert!(find_setting("nope").is_err());
    }
}
