mod config;
mod deliver;
mod detect;
mod hook;
mod install;
mod mcp;
mod run;
mod scrub;
mod sweep;
mod vault;
#[cfg(unix)]
mod wrap;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use std::io::{IsTerminal, Read, Write};
use vault::Vault;

#[derive(Parser)]
#[command(
    name = "tightlip",
    version,
    about = "Paste secrets into terminal coding agents without the model ever seeing them",
    after_help = "Start an agent through tightlip so pasted secrets are swapped for placeholders:\n  tightlip claude        tightlip codex        tightlip gemini        tightlip wrap -- <any agent>"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Store a secret (prompts without echo, or reads piped stdin)
    Add {
        name: String,
    },
    /// List stored secret names
    #[command(alias = "ls")]
    List {
        #[arg(long)]
        json: bool,
    },
    /// Delete a secret
    #[command(alias = "remove")]
    Rm {
        name: String,
    },
    /// Print a secret's value (only to an interactive terminal)
    Reveal {
        name: String,
    },
    /// Run a command with secrets filled in and its output scrubbed
    Run {
        /// Expose a secret as an environment variable: NAME or ENVVAR=NAME
        #[arg(short, long = "secret", value_name = "NAME")]
        secrets: Vec<String>,
        /// Treat the command as a single shell script
        #[arg(long)]
        script: bool,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Write a secret to a .env file, a cloud secret store, or any command
    Deliver {
        name: String,
        #[command(flatten)]
        delivery: deliver::Delivery,
    },
    /// Filter stdin: replace secrets with placeholders, storing new ones
    Redact {
        /// Only match known token formats (no entropy heuristics)
        #[arg(long)]
        strict: bool,
    },
    /// Filter stdin: replace values already in the vault with placeholders
    Scrub,
    /// Start an agent in a wrapper that swaps pasted secrets for placeholders
    Wrap {
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Remove stored secret values from agent transcript and history files
    Sweep {
        /// Files or directories (defaults to the known agents' history locations)
        paths: Vec<std::path::PathBuf>,
        /// Sweep again after this many seconds (repeatable), printing nothing
        #[arg(long, hide = true, value_name = "SECONDS")]
        after: Vec<u64>,
    },
    /// Set up an agent: claude, codex, gemini, opencode, grok, groq, aider, or all
    Install {
        agent: String,
        /// Print what would change without writing anything
        #[arg(long)]
        dry_run: bool,
    },
    /// Show or change settings: `tightlip config`, `tightlip config guess off`
    Config {
        /// guess, confirm or capture-output
        setting: Option<String>,
        /// on or off
        value: Option<String>,
        /// Print the settings instead of asking about each one
        #[arg(long)]
        list: bool,
    },
    /// Undo `tightlip install`
    Uninstall {
        agent: String,
        #[arg(long)]
        dry_run: bool,
    },
    /// Hook entry point used by agent integrations
    #[command(hide = true)]
    Hook {
        agent: String,
        event: String,
    },
    /// Write the distributable adapter files into a directory
    #[command(hide = true)]
    Adapters {
        dir: std::path::PathBuf,
    },
    /// MCP server (stdio) used by agent integrations
    #[command(hide = true)]
    Mcp,
    /// `tightlip <agent> [args]` is shorthand for `tightlip wrap -- <agent> [args]`
    #[command(external_subcommand)]
    Agent(Vec<String>),
}

fn wrap_command(command: Vec<String>) -> Result<i32> {
    #[cfg(unix)]
    {
        wrap::wrap(command)
    }
    #[cfg(not(unix))]
    {
        let _ = command;
        bail!("the paste wrapper is only available on macOS and Linux; use the agent's hook integration instead (tightlip install <agent>)")
    }
}

fn real_main() -> Result<i32> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Add { name } => {
            let mut vault = Vault::open()?;
            let value = if std::io::stdin().is_terminal() {
                rpassword::prompt_password(format!("Value for {name} (input hidden): "))?
            } else {
                let mut s = String::new();
                std::io::stdin().read_to_string(&mut s)?;
                s.trim_end_matches(['\r', '\n']).to_string()
            };
            let replaced = vault.entries().contains_key(&name);
            vault.put(&name, &value, "manual")?;
            println!(
                "{} {name}. Refer to it as {}",
                if replaced { "Replaced" } else { "Stored" },
                vault::placeholder(&name)
            );
            Ok(0)
        }
        Cmd::List { json } => {
            let vault = Vault::open()?;
            if json {
                let v: Vec<_> = vault
                    .entries()
                    .keys()
                    .map(|n| {
                        let kind = vault.kind_of(n);
                        serde_json::json!({"name": n, "kind": kind, "hint": detect::hint(&kind), "placeholder": vault::placeholder(n)})
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else if vault.entries().is_empty() {
                println!("No secrets stored. Paste one into an agent started with `tightlip <agent>`, or run `tightlip add NAME`.");
            } else {
                for name in vault.entries().keys() {
                    let kind = vault.kind_of(name);
                    println!("{name:<32} {kind}");
                    if let Some(hint) = detect::hint(&kind) {
                        println!("    {hint}");
                    }
                }
                let place = match vault.backend() {
                    vault::Backend::Keyring => "the OS keychain".to_string(),
                    vault::Backend::File => vault::home().join("secrets.json").display().to_string(),
                };
                eprintln!("\nValues are kept in {place}.");
            }
            Ok(0)
        }
        Cmd::Rm { name } => {
            if Vault::open()?.remove(&name)? {
                println!("Removed {name}.");
                Ok(0)
            } else {
                bail!("no secret named {name}")
            }
        }
        Cmd::Reveal { name } => {
            // Agents run commands without a terminal, so this keeps a model
            // from simply asking for the value.
            if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
                bail!("reveal only prints to an interactive terminal");
            }
            println!("{}", Vault::open()?.require(&name)?);
            Ok(0)
        }
        Cmd::Run { secrets, script, command } => {
            run::run(&Vault::open()?, &run::RunOpts { secrets, script, command })
        }
        Cmd::Deliver { name, delivery } => {
            println!("{}", deliver::deliver(&Vault::open()?, &name, &delivery)?);
            Ok(0)
        }
        Cmd::Redact { strict } => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text)?;
            let mode = if strict { detect::Mode::Strict } else { config::paste_mode() };
            let mut vault = Vault::open()?;
            let known = scrub::Scrubber::new(&vault.all()?).scrub(&text);
            let (out, _) = vault::capture(&mut vault, &known, mode)?;
            std::io::stdout().write_all(out.as_bytes())?;
            Ok(0)
        }
        Cmd::Scrub => {
            let mut data = Vec::new();
            std::io::stdin().read_to_end(&mut data)?;
            let s = scrub::Scrubber::new(&Vault::open()?.all()?);
            std::io::stdout().write_all(&s.scrub_bytes(&data))?;
            Ok(0)
        }
        Cmd::Wrap { command } => wrap_command(command),
        Cmd::Agent(command) => {
            if !install::AGENTS.iter().any(|a| a.binary == command[0]) {
                bail!(
                    "unknown command '{}'. To wrap an arbitrary program use: tightlip wrap -- {}",
                    command[0],
                    command.join(" ")
                );
            }
            wrap_command(command)
        }
        Cmd::Sweep { paths, after } => {
            let vault = Vault::open()?;
            if after.is_empty() {
                println!("{}", sweep::sweep(&vault, &paths)?);
            }
            // Used by the hooks: an agent writes a blocked prompt to its
            // transcript after the hook has returned.
            let mut waited = 0;
            for at in after {
                std::thread::sleep(std::time::Duration::from_secs(at.saturating_sub(waited)));
                waited = waited.max(at);
                let _ = sweep::sweep_paths(&vault, &paths);
            }
            Ok(0)
        }
        Cmd::Install { agent, dry_run } => {
            if !dry_run {
                config::first_run()?;
            }
            install::install(&agent, dry_run).map(|_| 0)
        }
        Cmd::Config { setting, value, list } => config::command(setting, value, list).map(|_| 0),
        Cmd::Uninstall { agent, dry_run } => install::uninstall(&agent, dry_run).map(|_| 0),
        Cmd::Hook { agent, event } => hook::main(&agent, &event),
        Cmd::Adapters { dir } => install::export(&dir).map(|_| 0),
        Cmd::Mcp => mcp::serve().map(|_| 0),
    }
}

fn main() {
    match real_main() {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("tightlip: {e:#}");
            std::process::exit(1);
        }
    }
}
