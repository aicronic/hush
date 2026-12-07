//! Per-agent setup. Every integration is generated here, so the installer
//! and the adapter files shipped in the repository cannot drift apart.

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct AgentInfo {
    pub name: &'static str,
    pub binary: &'static str,
    pub summary: &'static str,
}

pub const AGENTS: &[AgentInfo] = &[
    AgentInfo { name: "claude", binary: "claude", summary: "plugin: hooks, MCP server, skill" },
    AgentInfo { name: "codex", binary: "codex", summary: "hooks, MCP server, AGENTS.md" },
    AgentInfo { name: "gemini", binary: "gemini", summary: "extension: hooks, MCP server, GEMINI.md" },
    AgentInfo { name: "opencode", binary: "opencode", summary: "plugin, AGENTS.md" },
    AgentInfo { name: "grok", binary: "grok", summary: "hooks, MCP server" },
    AgentInfo { name: "groq", binary: "groq", summary: "paste wrapper, .groq/context.md in this project" },
    AgentInfo { name: "aider", binary: "aider", summary: "paste wrapper, read-only instructions file" },
];

/// What the model is told about working with placeholders.
pub const INSTRUCTIONS: &str = r#"# Secrets (tightlip)

Secret values in this session are replaced by placeholders such as {{tightlip:STRIPE_SECRET_KEY}}. You never see the real value and you do not need it.

- Use a secret in a shell command by writing the placeholder where the value goes and running the command through tightlip:
  `tightlip run --script -- 'curl -H "Authorization: Bearer {{tightlip:STRIPE_SECRET_KEY}}" https://api.stripe.com/v1/balance'`
  or expose it as an environment variable: `tightlip run -s STRIPE_SECRET_KEY -- npm run deploy`
- `tightlip list` shows the stored names, what kind each secret is, and a note on how to use it where the obvious way fails (which header, which endpoint).
- If a service rejects a secret, read that note and check the endpoint and auth scheme before telling the user the value is wrong. Do not judge a secret by its length: many providers now add a prefix and a checksum.
- When the user asks for a secret to be put somewhere, deliver it; never write a placeholder into a config or .env file yourself:
  - `tightlip deliver NAME --to dotenv [--file path/.env] [--as VAR]`
  - `tightlip deliver NAME --to cloudflare [--project <worker>] [--environment <env>]` (Workers secret, via wrangler)
  - `tightlip deliver NAME --to cloudflare-pages --project <project>`
  - `tightlip deliver NAME --to github [--repo owner/repo]`, `--to vercel [--environment production]`, `--to fly [--project <app>]`
  - `tightlip deliver NAME --to file --file <path>` (for keys and certificates)
  - `tightlip deliver NAME --to exec -- <command that reads the value on stdin>` (anything else)
- If the user wants to give you a new secret, they can paste it into the chat when the agent was started with `tightlip <agent>`, or run `tightlip add NAME` in their own terminal.
- Do not try to print, decode or transform a secret. Command output is scrubbed, and the value would be exposed to you for no benefit.
"#;

struct Ctx {
    dry: bool,
}

impl Ctx {
    fn say(&self, done: &str, planned: &str, what: &str) {
        println!("  {} {what}", if self.dry { planned } else { done });
    }

    fn write(&self, path: &Path, content: &str) -> Result<()> {
        self.say("wrote", "would write", &path.display().to_string());
        if self.dry {
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, content).with_context(|| format!("writing {}", path.display()))
    }

    fn remove(&self, path: &Path) -> Result<()> {
        if !path.exists() {
            return Ok(());
        }
        self.say("removed", "would remove", &path.display().to_string());
        if self.dry {
            return Ok(());
        }
        if path.is_dir() {
            fs::remove_dir_all(path)?;
        } else {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    /// Insert or replace a marked block in a text file the user also edits.
    fn set_block(&self, path: &Path, body: Option<&str>, open: &str, close: &str) -> Result<()> {
        let existing = fs::read_to_string(path).unwrap_or_default();
        let stripped = match (existing.find(open), existing.find(close)) {
            (Some(a), Some(b)) if b > a => {
                let mut s = existing[..a].trim_end().to_string();
                let rest = existing[b + close.len()..].trim_start();
                if !s.is_empty() && !rest.is_empty() {
                    s.push_str("\n\n");
                }
                s.push_str(rest);
                s
            }
            _ => existing.clone(),
        };
        let next = match body {
            Some(body) => {
                let mut s = stripped.trim_end().to_string();
                if !s.is_empty() {
                    s.push_str("\n\n");
                }
                format!("{s}{open}\n{}\n{close}\n", body.trim_end())
            }
            None if stripped.trim().is_empty() => String::new(),
            None => format!("{}\n", stripped.trim_end()),
        };
        if next == existing {
            return Ok(());
        }
        if next.is_empty() {
            return self.remove(path);
        }
        self.say("updated", "would update", &path.display().to_string());
        if self.dry {
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, next).with_context(|| format!("writing {}", path.display()))
    }

    /// Add our entries to a hooks file shared with the user's own hooks, or
    /// with `ours = None` take them out again.
    fn merge_hooks(&self, path: &Path, agent: &str, ours: Option<&Value>) -> Result<()> {
        let mut root: Value = match fs::read_to_string(path) {
            Ok(s) if !s.trim().is_empty() => serde_json::from_str(&s).with_context(|| {
                format!("{} is not valid JSON; fix or remove it and run this again", path.display())
            })?,
            _ => json!({}),
        };
        let before = root.clone();
        let marker = format!(" hook {agent} ");
        let is_ours = |entry: &Value| entry.to_string().contains(&marker);
        let hooks = root
            .as_object_mut()
            .ok_or_else(|| anyhow!("{} is not a JSON object", path.display()))?
            .entry("hooks")
            .or_insert_with(|| json!({}));
        let map = hooks
            .as_object_mut()
            .ok_or_else(|| anyhow!("'hooks' in {} is not an object", path.display()))?;
        for list in map.values_mut() {
            if let Some(arr) = list.as_array_mut() {
                arr.retain(|e| !is_ours(e));
            }
        }
        if let Some(ours) = ours {
            for (event, entries) in ours["hooks"].as_object().unwrap() {
                let list = map.entry(event.clone()).or_insert_with(|| json!([]));
                if let Some(arr) = list.as_array_mut() {
                    arr.extend(entries.as_array().unwrap().iter().cloned());
                }
            }
        }
        map.retain(|_, v| v.as_array().is_none_or(|a| !a.is_empty()));
        if map.is_empty() {
            root.as_object_mut().unwrap().remove("hooks");
        }
        if root == before {
            return Ok(());
        }
        if root.as_object().unwrap().is_empty() {
            return self.remove(path);
        }
        self.write(path, &(serde_json::to_string_pretty(&root)? + "\n"))
    }

    /// Run one of the agent's own management commands.
    fn run(&self, program: &str, args: &[&str]) -> bool {
        let shown = format!("{program} {}", args.join(" "));
        if self.dry {
            println!("  would run {shown}");
            return true;
        }
        let ok = Command::new(program)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        println!("  {} {shown}", if ok { "ran" } else { "FAILED:" });
        ok
    }
}

fn on_path(binary: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|p| p.join(binary).is_file()))
        .unwrap_or(false)
}

fn home() -> Result<PathBuf> {
    dirs::home_dir().ok_or_else(|| anyhow!("cannot find your home directory"))
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap() + "\n"
}

fn hook(bin: &str, agent: &str, event: &str, timeout: u64) -> Value {
    json!({"type": "command", "command": format!("{bin} hook {agent} {event}"), "timeout": timeout})
}

pub fn claude_hooks(bin: &str) -> Value {
    json!({"hooks": {
        "UserPromptSubmit": [{"hooks": [hook(bin, "claude", "prompt", 15)]}],
        "PreToolUse": [{"matcher": "*", "hooks": [hook(bin, "claude", "pre-tool", 15)]}],
        "PostToolUse": [{"matcher": "*", "hooks": [hook(bin, "claude", "post-tool", 15)]}],
        "Stop": [{"hooks": [hook(bin, "claude", "stop", 15)]}]
    }})
}

pub fn codex_hooks(bin: &str) -> Value {
    json!({"hooks": {
        "UserPromptSubmit": [{"hooks": [hook(bin, "codex", "prompt", 15)]}],
        "PreToolUse": [{"hooks": [hook(bin, "codex", "pre-tool", 15)]}],
        "PostToolUse": [{"hooks": [hook(bin, "codex", "post-tool", 15)]}]
    }})
}

pub fn gemini_hooks(bin: &str) -> Value {
    // Gemini CLI timeouts are in milliseconds.
    let h = |event: &str| {
        let mut v = hook(bin, "gemini", event, 15000);
        v["name"] = json!(format!("tightlip-{event}"));
        v
    };
    json!({"hooks": {
        "BeforeAgent": [{"hooks": [h("prompt")]}],
        "BeforeTool": [{"matcher": ".*", "hooks": [h("pre-tool")]}],
        "AfterTool": [{"matcher": ".*", "hooks": [h("post-tool")]}]
    }})
}

pub fn grok_hooks(bin: &str) -> Value {
    // Grok Build lets a failing hook through unless failClosed is set.
    let h = |event: &str| {
        let mut v = hook(bin, "grok", event, 15);
        v["failClosed"] = json!(true);
        v
    };
    json!({"hooks": {
        "UserPromptSubmit": [{"hooks": [h("prompt")]}],
        "PreToolUse": [{"hooks": [h("pre-tool")]}]
    }})
}

fn skill() -> String {
    format!(
        "---\nname: secrets\ndescription: How to use, store and deliver API keys, tokens and passwords with tightlip placeholders such as {{{{tightlip:NAME}}}}. Use whenever a task involves a secret, a .env file, or setting a secret in Cloudflare, GitHub, Vercel or Fly.\n---\n\n{INSTRUCTIONS}"
    )
}

fn opencode_v1(bin: &str) -> String {
    format!(
        r#"// tightlip integration for opencode 0.x/1.x. Generated by `tightlip install opencode`.
import {{ spawnSync }} from "node:child_process"

const TIGHTLIP = {bin:?}

function filter(args: string[], text: string): string {{
  const r = spawnSync(TIGHTLIP, args, {{ input: text, encoding: "utf8", maxBuffer: 256 * 1024 * 1024 }})
  // Failing here stops the message or tool result rather than letting a
  // secret through.
  if (r.status !== 0) throw new Error(`tightlip ${{args.join(" ")}} failed: ${{r.stderr || r.error}}`)
  return r.stdout
}}

const quote = (s: string) => "'" + s.replace(/'/g, "'\\''") + "'"
const isTightlip = (c: string) => /^\s*(\S*\/)?tightlip(\s|$)/.test(c)

export const Tightlip = async () => ({{
  "chat.message": async (_input: any, output: any) => {{
    for (const part of output.parts ?? []) {{
      if (part.type === "text" && typeof part.text === "string") part.text = filter(["redact"], part.text)
    }}
  }},
  "tool.execute.before": async (_input: any, output: any) => {{
    const cmd = output.args?.command
    if (typeof cmd === "string" && cmd.includes("{{{{tightlip:") && !isTightlip(cmd)) {{
      output.args.command = `${{TIGHTLIP}} run --script -- ${{quote(cmd)}}`
    }}
  }},
  "tool.execute.after": async (_input: any, output: any) => {{
    if (typeof output.output === "string") output.output = filter(["redact", "--strict"], output.output)
  }},
}})
"#
    )
}

fn opencode_v2(bin: &str) -> String {
    format!(
        r#"// tightlip integration for opencode 2.x. Generated by `tightlip install opencode`.
import {{ Plugin }} from "@opencode/plugin"
import {{ spawnSync }} from "node:child_process"

const TIGHTLIP = {bin:?}

function filter(args: string[], text: string): string {{
  const r = spawnSync(TIGHTLIP, args, {{ input: text, encoding: "utf8", maxBuffer: 256 * 1024 * 1024 }})
  if (r.status !== 0) throw new Error(`tightlip ${{args.join(" ")}} failed: ${{r.stderr || r.error}}`)
  return r.stdout
}}

const quote = (s: string) => "'" + s.replace(/'/g, "'\\''") + "'"
const isTightlip = (c: string) => /^\s*(\S*\/)?tightlip(\s|$)/.test(c)

export default Plugin.define({{
  id: "tightlip",
  async setup(ctx) {{
    await ctx.session.hook("prompt", (e) => {{
      e.prompt.text = filter(["redact"], e.prompt.text)
    }})
    await ctx.shell.hook("create.before", (e) => {{
      if (typeof e.command === "string" && e.command.includes("{{{{tightlip:") && !isTightlip(e.command)) {{
        e.command = `${{TIGHTLIP}} run --script -- ${{quote(e.command)}}`
      }}
    }})
  }},
}})
"#
    )
}

fn gemini_manifest(bin: &str) -> Value {
    json!({
        "name": "tightlip",
        "version": env!("CARGO_PKG_VERSION"),
        "description": "Keeps pasted secrets out of the model's context",
        "mcpServers": {"tightlip": {"command": bin, "args": ["mcp"]}},
        "contextFileName": "GEMINI.md"
    })
}

/// Write the Claude Code plugin under `dir`.
fn claude_plugin(ctx: &Ctx, dir: &Path, bin: &str) -> Result<()> {
    ctx.write(
        &dir.join(".claude-plugin/plugin.json"),
        &pretty(&json!({
            "name": "tightlip",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Paste secrets into the chat without the model ever seeing them",
            "license": "MIT",
            "keywords": ["secrets", "security", "env"]
        })),
    )?;
    ctx.write(&dir.join("hooks/hooks.json"), &pretty(&claude_hooks(bin)))?;
    ctx.write(
        &dir.join(".mcp.json"),
        &pretty(&json!({"mcpServers": {"tightlip": {"command": bin, "args": ["mcp"]}}})),
    )?;
    ctx.write(&dir.join("skills/secrets/SKILL.md"), &skill())
}

fn gemini_extension(ctx: &Ctx, dir: &Path, bin: &str) -> Result<()> {
    ctx.write(&dir.join("gemini-extension.json"), &pretty(&gemini_manifest(bin)))?;
    ctx.write(&dir.join("hooks/hooks.json"), &pretty(&gemini_hooks(bin)))?;
    ctx.write(&dir.join("GEMINI.md"), INSTRUCTIONS)
}

const MD_OPEN: &str = "<!-- tightlip:start -->";
const MD_CLOSE: &str = "<!-- tightlip:end -->";
const TOML_OPEN: &str = "# tightlip:start";
const TOML_CLOSE: &str = "# tightlip:end";
const MARKETPLACE: &str = "tightlip-local";

fn instructions_file() -> PathBuf {
    crate::vault::home().join("instructions.md")
}

/// Extra arguments for agents that take their instructions on the command
/// line. Called by the paste wrapper.
#[cfg(unix)]
pub fn wrap_args(command: &mut Vec<String>) {
    let name = Path::new(&command[0]).file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name == "aider" && !command.iter().any(|a| a == "--read") {
        let path = instructions_file();
        let _ = fs::create_dir_all(crate::vault::home());
        if fs::write(&path, INSTRUCTIONS).is_ok() {
            command.push("--read".into());
            command.push(path.to_string_lossy().into_owned());
        }
    }
}

/// Major version of the installed opencode, if it can be determined.
fn opencode_major() -> Option<u32> {
    let out = Command::new("opencode").arg("--version").stdin(std::process::Stdio::null()).output().ok()?;
    parse_major(&String::from_utf8_lossy(&out.stdout))
}

fn parse_major(version_output: &str) -> Option<u32> {
    version_output
        .split_whitespace()
        .rev()
        .find_map(|word| word.trim_start_matches('v').split('.').next()?.parse().ok())
}

fn mcp_toml(bin: &str) -> String {
    format!("[mcp_servers.tightlip]\ncommand = {bin:?}\nargs = [\"mcp\"]")
}

fn setup(ctx: &Ctx, agent: &str, bin: &str, enable: bool) -> Result<()> {
    let home = home()?;
    let data = crate::vault::home();
    match agent {
        "claude" => {
            let market = data.join("claude");
            if enable {
                ctx.write(
                    &market.join(".claude-plugin/marketplace.json"),
                    &pretty(&json!({
                        "name": MARKETPLACE,
                        "owner": {"name": "tightlip"},
                        "plugins": [{"name": "tightlip", "source": "./plugin", "description": "Paste secrets into the chat without the model ever seeing them"}]
                    })),
                )?;
                claude_plugin(ctx, &market.join("plugin"), bin)?;
                if on_path("claude") {
                    let dir = market.to_string_lossy().into_owned();
                    // Re-adding refreshes an existing marketplace entry.
                    ctx.run("claude", &["plugin", "marketplace", "add", &dir]);
                    ctx.run("claude", &["plugin", "install", &format!("tightlip@{MARKETPLACE}")]);
                } else {
                    println!("  claude is not on PATH. Once it is: claude plugin marketplace add {} && claude plugin install tightlip@{MARKETPLACE}", market.display());
                }
                println!("  Start it with `tightlip claude`. Already-running sessions pick the plugin up after /reload-plugins.");
            } else {
                if on_path("claude") {
                    ctx.run("claude", &["plugin", "uninstall", &format!("tightlip@{MARKETPLACE}")]);
                    ctx.run("claude", &["plugin", "marketplace", "remove", MARKETPLACE]);
                }
                ctx.remove(&market)?;
            }
        }
        "codex" => {
            let dir = home.join(".codex");
            let hooks = codex_hooks(bin);
            ctx.merge_hooks(&dir.join("hooks.json"), "codex", enable.then_some(&hooks))?;
            let toml = mcp_toml(bin);
            ctx.set_block(&dir.join("config.toml"), enable.then_some(toml.as_str()), TOML_OPEN, TOML_CLOSE)?;
            ctx.set_block(&dir.join("AGENTS.md"), enable.then_some(INSTRUCTIONS), MD_OPEN, MD_CLOSE)?;
            if enable {
                println!("  Codex skips new hooks until you approve them: run /hooks inside Codex once. Then start it with `tightlip codex`.");
            }
        }
        "gemini" => {
            let dir = home.join(".gemini/extensions/tightlip");
            if enable {
                gemini_extension(ctx, &dir, bin)?;
                println!("  Start it with `tightlip gemini`. Hooks need a Gemini CLI version with hook support; older versions still get the paste wrapper, MCP server and instructions.");
            } else {
                ctx.remove(&dir)?;
            }
        }
        "opencode" => {
            let dir = home.join(".config/opencode");
            // The two plugin layouts must not coexist: opencode 0.x and 1.x
            // refuse to start when a `plugins` directory is present.
            ctx.remove(&dir.join("plugin/tightlip.ts"))?;
            ctx.remove(&dir.join("plugins/tightlip"))?;
            if enable {
                if opencode_major().is_some_and(|major| major < 2) {
                    ctx.write(&dir.join("plugin/tightlip.ts"), &opencode_v1(bin))?;
                } else {
                    ctx.write(&dir.join("plugins/tightlip/index.ts"), &opencode_v2(bin))?;
                }
            } else {
                // Leave no empty directory behind for opencode to reject.
                for sub in ["plugins", "plugin"] {
                    let d = dir.join(sub);
                    if !ctx.dry && fs::read_dir(&d).is_ok_and(|mut entries| entries.next().is_none()) {
                        let _ = fs::remove_dir(&d);
                    }
                }
            }
            ctx.set_block(&dir.join("AGENTS.md"), enable.then_some(INSTRUCTIONS), MD_OPEN, MD_CLOSE)?;
            if enable {
                println!("  Start it with `tightlip opencode`.");
            }
        }
        "grok" => {
            let dir = home.join(".grok");
            let path = dir.join("hooks/tightlip.json");
            if enable {
                ctx.write(&path, &pretty(&grok_hooks(bin)))?;
            } else {
                ctx.remove(&path)?;
            }
            let toml = mcp_toml(bin);
            ctx.set_block(&dir.join("config.toml"), enable.then_some(toml.as_str()), TOML_OPEN, TOML_CLOSE)?;
            if enable {
                println!("  Start it with `tightlip grok`.");
            }
        }
        "groq" => {
            // Groq Code CLI has no hooks or MCP; it reads this file from the
            // project it is started in.
            ctx.set_block(Path::new(".groq/context.md"), enable.then_some(INSTRUCTIONS), MD_OPEN, MD_CLOSE)?;
            if enable {
                println!("  Groq Code CLI has no hook system, so secrets are only caught when you start it with `tightlip groq`.");
            }
        }
        "aider" => {
            if enable {
                ctx.write(&instructions_file(), INSTRUCTIONS)?;
                println!("  Aider has no hook system, so secrets are only caught when you start it with `tightlip aider` (which also loads the instructions file).");
            } else {
                ctx.remove(&instructions_file())?;
            }
        }
        other => bail!("unknown agent '{other}'"),
    }
    Ok(())
}

fn each(agent: &str, dry: bool, enable: bool) -> Result<()> {
    let ctx = Ctx { dry };
    let bin = crate::hook::tightlip_bin();
    let targets: Vec<&AgentInfo> = if agent == "all" {
        let found: Vec<&AgentInfo> = AGENTS.iter().filter(|a| on_path(a.binary)).collect();
        if found.is_empty() {
            bail!("none of the supported agents are on PATH");
        }
        found
    } else {
        match AGENTS.iter().find(|a| a.name == agent) {
            Some(a) => vec![a],
            None => {
                let names: Vec<&str> = AGENTS.iter().map(|a| a.name).collect();
                bail!("unknown agent '{agent}'. Choose one of: {}, all. Any other terminal agent works with `tightlip wrap -- <command>`.", names.join(", "));
            }
        }
    };
    for a in targets {
        println!("{} ({}):", a.name, a.summary);
        setup(&ctx, a.name, &bin, enable)?;
    }
    Ok(())
}

pub fn install(agent: &str, dry: bool) -> Result<()> {
    each(agent, dry, true)
}

pub fn uninstall(agent: &str, dry: bool) -> Result<()> {
    each(agent, dry, false)
}

/// Write the distributable adapter files, which call `tightlip` from PATH.
pub fn export(root: &Path) -> Result<()> {
    let ctx = Ctx { dry: false };
    let bin = "tightlip";
    ctx.write(
        &root.join(".claude-plugin/marketplace.json"),
        &pretty(&json!({
            "name": "tightlip",
            "owner": {"name": "tightlip"},
            "plugins": [{"name": "tightlip", "source": "./adapters/claude", "description": "Paste secrets into the chat without the model ever seeing them"}]
        })),
    )?;
    let adapters = root.join("adapters");
    claude_plugin(&ctx, &adapters.join("claude"), bin)?;
    gemini_extension(&ctx, &adapters.join("gemini"), bin)?;
    ctx.write(&adapters.join("codex/hooks.json"), &pretty(&codex_hooks(bin)))?;
    ctx.write(&adapters.join("codex/config.toml"), &(mcp_toml(bin) + "\n"))?;
    ctx.write(&adapters.join("grok/hooks.json"), &pretty(&grok_hooks(bin)))?;
    ctx.write(&adapters.join("opencode/plugin/tightlip.ts"), &opencode_v1(bin))?;
    ctx.write(&adapters.join("opencode/plugins/tightlip/index.ts"), &opencode_v2(bin))?;
    ctx.write(&adapters.join("INSTRUCTIONS.md"), INSTRUCTIONS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hooks_merge_keeps_user_entries_and_is_reversible() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hooks.json");
        let user = json!({"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "/my/own.sh"}]}]}});
        fs::write(&path, user.to_string()).unwrap();
        let ctx = Ctx { dry: false };
        let ours = codex_hooks("/bin/tightlip");

        ctx.merge_hooks(&path, "codex", Some(&ours)).unwrap();
        ctx.merge_hooks(&path, "codex", Some(&ours)).unwrap();
        let merged: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(merged["hooks"]["PreToolUse"].as_array().unwrap().len(), 2);
        assert_eq!(merged["hooks"]["UserPromptSubmit"].as_array().unwrap().len(), 1);

        ctx.merge_hooks(&path, "codex", None).unwrap();
        let restored: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(restored, user);
    }

    #[test]
    fn hooks_file_we_created_is_removed_on_uninstall() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hooks.json");
        let ctx = Ctx { dry: false };
        ctx.merge_hooks(&path, "codex", Some(&codex_hooks("tightlip"))).unwrap();
        assert!(path.exists());
        ctx.merge_hooks(&path, "codex", None).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn invalid_hooks_file_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hooks.json");
        fs::write(&path, "{ not json").unwrap();
        let err = Ctx { dry: false }.merge_hooks(&path, "codex", Some(&codex_hooks("tightlip")));
        assert!(err.is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "{ not json");
    }

    #[test]
    fn block_is_added_replaced_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "model = \"x\"\n").unwrap();
        let ctx = Ctx { dry: false };
        ctx.set_block(&path, Some("[a]\nb = 1"), TOML_OPEN, TOML_CLOSE).unwrap();
        ctx.set_block(&path, Some("[a]\nb = 2"), TOML_OPEN, TOML_CLOSE).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "model = \"x\"\n\n# tightlip:start\n[a]\nb = 2\n# tightlip:end\n"
        );
        ctx.set_block(&path, None, TOML_OPEN, TOML_CLOSE).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "model = \"x\"\n");
    }

    #[test]
    fn opencode_version_parsing() {
        assert_eq!(parse_major("0.15.0\n"), Some(0));
        assert_eq!(parse_major("opencode v2.4.5"), Some(2));
        assert_eq!(parse_major("1.0.3"), Some(1));
        assert_eq!(parse_major("not a version"), None);
    }

    #[test]
    fn dry_run_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a/b.json");
        Ctx { dry: true }.write(&path, "x").unwrap();
        assert!(!path.exists());
    }
}
