//! Hook entry points. Each agent calls `tightlip hook <agent> <event>` with a
//! JSON payload on stdin and reads a JSON decision from stdout.

use crate::detect::Mode;
use crate::run::placeholders_in;
use crate::scrub::{scrub_json, Scrubber};
use crate::vault::{self, Vault};
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::io::Read;
use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Agent {
    Claude,
    Codex,
    Gemini,
    /// Grok Build, and any agent whose hooks can block but not rewrite.
    Grok,
}

impl Agent {
    fn parse(s: &str) -> Result<Agent> {
        Ok(match s {
            "claude" => Agent::Claude,
            "codex" => Agent::Codex,
            "gemini" => Agent::Gemini,
            "grok" | "cursor" | "generic" => Agent::Grok,
            other => bail!("no hook integration for '{other}'"),
        })
    }

    fn history_file(self) -> Option<PathBuf> {
        let home = dirs::home_dir()?;
        Some(match self {
            Agent::Claude => home.join(".claude/history.jsonl"),
            Agent::Codex => home.join(".codex/history.jsonl"),
            _ => return None,
        })
    }
}

/// What a hook tells the agent to do.
#[derive(Debug, PartialEq)]
pub enum Decision {
    /// No opinion; the agent carries on.
    Pass,
    /// Stop the prompt before the model sees it.
    BlockPrompt(String),
    /// Refuse the tool call, telling the model why.
    DenyTool(String),
    /// Run this tool input instead.
    RewriteTool(Value),
    /// Show the model this tool output instead.
    ReplaceOutput(Value),
}

fn field<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    keys.iter().find_map(|k| v.get(*k)).filter(|v| !v.is_null())
}

pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// How the rewritten command refers to this binary.
pub fn tightlip_bin() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(str::to_string))
        .filter(|p| !p.contains(char::is_whitespace) && !p.contains('\''))
        .unwrap_or_else(|| "tightlip".to_string())
}

fn is_tightlip_command(cmd: &str) -> bool {
    let first = cmd.split_whitespace().next().unwrap_or("");
    first.rsplit('/').next() == Some("tightlip")
}

fn strings_in(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| strings_in(x, out)),
        Value::Object(o) => o.values().for_each(|x| strings_in(x, out)),
        _ => {}
    }
}

fn secret_path(path: &str) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    name.starts_with(".env")
        || name.ends_with(".env")
        || name.ends_with(".pem")
        || name.ends_with(".key")
        || name == ".dev.vars"
        || name == ".npmrc"
}

pub fn on_prompt(vault: Result<Vault>, input: &Value) -> Decision {
    let Some(prompt) =
        field(input, &["prompt", "userPrompt", "user_prompt", "text", "message"]).and_then(Value::as_str)
    else {
        return Decision::Pass;
    };
    let mut vault = match vault {
        Ok(v) => v,
        Err(e) => {
            // Without a vault only fresh detection is possible. Block if
            // that finds something; never let a secret through by default.
            return if crate::detect::find(prompt, crate::config::paste_mode()).is_empty() {
                Decision::Pass
            } else {
                Decision::BlockPrompt(format!(
                    "Your message looks like it contains a secret, and tightlip could not open its vault to store it ({e:#}). The message was not sent."
                ))
            };
        }
    };
    match vault::redact_text(&mut vault, prompt, crate::config::paste_mode()) {
        Ok((_, names)) if names.is_empty() => Decision::Pass,
        Ok((redacted, names)) => {
            let list: Vec<String> = names.iter().map(|n| vault::placeholder(n)).collect();
            let guessed = names
                .iter()
                .any(|n| vault.entries().get(n).is_some_and(|e| e.kind == "high-entropy"));
            let guess_note = if guessed {
                " This one was a guess, with no label or known format; `tightlip config guess off` stops guessing."
            } else {
                ""
            };
            Decision::BlockPrompt(format!(
                "tightlip stopped this message before the model saw it and stored the secret as {}.\n\nSend it again with the placeholder in place of the value:\n\n{}\n\nStart the agent with `tightlip <agent>` and pasted secrets are swapped automatically. Not a secret? Run `tightlip rm {}` and send the original again.{}",
                list.join(", "),
                redacted,
                names[0],
                guess_note
            ))
        }
        Err(e) => Decision::BlockPrompt(format!(
            "Your message looks like it contains a secret and tightlip could not store it ({e:#}). The message was not sent."
        )),
    }
}

pub fn on_pre_tool(agent: Agent, vault: Result<Vault>, input: &Value) -> Decision {
    let Some(tool_input) = field(input, &["tool_input", "toolInput"]) else {
        return Decision::Pass;
    };
    let mut strings = Vec::new();
    strings_in(tool_input, &mut strings);
    let uses_placeholder = strings.iter().any(|s| !placeholders_in(s).is_empty());

    let vault = match vault {
        Ok(v) => v,
        Err(_) if !uses_placeholder => return Decision::Pass,
        Err(e) => return Decision::DenyTool(format!("tightlip could not open its vault: {e:#}")),
    };
    let secrets = match vault.all() {
        Ok(s) => s,
        Err(e) => return Decision::DenyTool(format!("tightlip could not read its vault: {e:#}")),
    };
    let scrubber = Scrubber::new(&secrets);
    if strings.iter().any(|s| scrubber.contains_secret(s)) {
        return Decision::DenyTool(
            "This tool call contains the raw value of a stored secret. Use its {{tightlip:NAME}} placeholder instead; run `tightlip list` for the names.".into(),
        );
    }
    if !uses_placeholder {
        return Decision::Pass;
    }

    let unknown: Vec<String> = strings
        .iter()
        .flat_map(|s| placeholders_in(s))
        .filter(|n| !vault.entries().contains_key(n))
        .collect();

    if let Some(cmd) = tool_input.get("command").and_then(Value::as_str) {
        if is_tightlip_command(cmd) {
            return Decision::Pass;
        }
        if !unknown.is_empty() {
            let known: Vec<&str> = vault.entries().keys().map(String::as_str).collect();
            return Decision::DenyTool(format!(
                "No stored secret named {}. Available: {}. Ask the user to paste it or run `tightlip add NAME`.",
                unknown.join(", "),
                if known.is_empty() { "none".to_string() } else { known.join(", ") }
            ));
        }
        let wrapped = format!("{} run --script -- {}", tightlip_bin(), sh_quote(cmd));
        if agent == Agent::Grok {
            return Decision::DenyTool(format!(
                "Commands that use a secret placeholder must run through tightlip. Run this instead:\n{wrapped}"
            ));
        }
        let mut new_input = tool_input.clone();
        new_input["command"] = Value::String(wrapped);
        return Decision::RewriteTool(new_input);
    }

    let path = field(tool_input, &["file_path", "path", "filePath", "notebook_path"])
        .and_then(Value::as_str)
        .unwrap_or("");
    if secret_path(path) && unknown.is_empty() {
        return Decision::DenyTool(format!(
            "A placeholder written to {path} would be stored literally, not as the secret. Use `tightlip deliver NAME --to dotenv --file {path}` (or `--to file`) to put the real value there."
        ));
    }
    Decision::Pass
}

/// Store and replace secrets of known formats in every string of `v`.
fn capture_json(vault: &mut Vault, v: &mut Value) -> bool {
    match v {
        Value::String(text) => match vault::capture(vault, text, Mode::Strict) {
            Ok((out, names)) if !names.is_empty() => {
                *text = out;
                true
            }
            _ => false,
        },
        Value::Array(items) => items.iter_mut().fold(false, |acc, i| capture_json(vault, i) | acc),
        Value::Object(map) => map.values_mut().fold(false, |acc, i| capture_json(vault, i) | acc),
        _ => false,
    }
}

pub fn on_post_tool(vault: Result<Vault>, input: &Value) -> Decision {
    let Some(response) = field(input, &["tool_response", "toolResponse", "tool_output"]) else {
        return Decision::Pass;
    };
    let Ok(mut vault) = vault else { return Decision::Pass };
    let Ok(secrets) = vault.all() else { return Decision::Pass };
    let mut response = response.clone();
    let mut changed = scrub_json(&Scrubber::new(&secrets), &mut response);
    if crate::config::load().capture_output {
        changed |= capture_json(&mut vault, &mut response);
    }
    if changed {
        Decision::ReplaceOutput(response)
    } else {
        Decision::Pass
    }
}

fn as_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => serde_json::to_string_pretty(other).unwrap_or_default(),
    }
}

/// Encode a decision in the agent's hook output format.
pub fn render(agent: Agent, decision: &Decision) -> Option<Value> {
    Some(match (decision, agent) {
        (Decision::Pass, _) => return None,

        (Decision::BlockPrompt(msg), Agent::Claude) => json!({
            "decision": "block",
            "reason": msg,
            "hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": true}
        }),
        (Decision::BlockPrompt(msg), Agent::Gemini) => json!({"decision": "deny", "reason": msg}),
        (Decision::BlockPrompt(msg), _) => json!({"decision": "block", "reason": msg}),

        (Decision::DenyTool(msg), Agent::Claude | Agent::Codex) => json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": msg
            }
        }),
        (Decision::DenyTool(msg), _) => json!({"decision": "deny", "reason": msg}),

        (Decision::RewriteTool(input), Agent::Claude) => {
            // "ask" shows the user the wrapped command before a secret is
            // used. `tightlip config confirm off` skips that prompt.
            let decision = if crate::config::load().confirm { "ask" } else { "allow" };
            json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": decision,
                    "permissionDecisionReason": "tightlip fills in the secret and scrubs the output",
                    "updatedInput": input
                }
            })
        }
        // Codex treats "ask" as a hook failure, so a rewrite has to allow.
        (Decision::RewriteTool(input), Agent::Codex) => json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow",
                "updatedInput": input
            }
        }),
        (Decision::RewriteTool(input), Agent::Gemini) => {
            json!({"hookSpecificOutput": {"tool_input": input}})
        }
        (Decision::RewriteTool(_), Agent::Grok) => return None,

        (Decision::ReplaceOutput(out), Agent::Claude) => json!({
            "hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": out}
        }),
        (Decision::ReplaceOutput(out), Agent::Codex) => json!({
            "decision": "block",
            "reason": format!("tightlip replaced secret values in this tool's output with placeholders. The output was:\n{}", as_text(out))
        }),
        (Decision::ReplaceOutput(out), Agent::Gemini) => json!({
            "decision": "deny",
            "reason": format!("tightlip replaced secret values in this tool's output with placeholders. The output was:\n{}", as_text(out))
        }),
        // Grok Build ignores PostToolUse output.
        (Decision::ReplaceOutput(_), Agent::Grok) => return None,
    })
}

/// Where this session's prompt may have been written.
fn session_files(agent: Agent, input: &Value) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = Vec::new();
    if let Some(t) = field(input, &["transcript_path", "transcriptPath"]).and_then(Value::as_str) {
        paths.push(PathBuf::from(t));
    }
    paths.extend(agent.history_file());
    paths
}

/// Clean stored secrets out of this session's transcript and the agent's
/// prompt history.
fn sweep_session(agent: Agent, input: &Value) {
    let Ok(vault) = Vault::open() else { return };
    let _ = crate::sweep::sweep_paths(&vault, &session_files(agent, input));
}

/// A blocked prompt is written to disk after the hook returns, so leave a
/// detached process behind to clean up shortly afterwards.
fn sweep_later(agent: Agent, input: &Value) {
    let paths = session_files(agent, input);
    let Ok(exe) = std::env::current_exe() else { return };
    if paths.is_empty() {
        return;
    }
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("sweep").args(["--after", "2", "--after", "10", "--after", "60"]).args(&paths);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Its own session, so it outlives the hook and the agent's turn.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }
    let _ = cmd.spawn();
}

pub fn main(agent: &str, event: &str) -> Result<i32> {
    let agent = Agent::parse(agent)?;
    let mut raw = String::new();
    std::io::stdin().read_to_string(&mut raw)?;
    let input: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);

    let decision = match event {
        "prompt" => on_prompt(Vault::open(), &input),
        "pre-tool" => on_pre_tool(agent, Vault::open(), &input),
        "post-tool" => on_post_tool(Vault::open(), &input),
        "stop" => Decision::Pass,
        other => bail!("unknown hook event '{other}'"),
    };
    if let Some(out) = render(agent, &decision) {
        println!("{out}");
    }
    if matches!(event, "prompt" | "stop") {
        sweep_session(agent, &input);
    }
    if matches!(decision, Decision::BlockPrompt(_)) {
        sweep_later(agent, &input);
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::test_vault;

    // Split so secret scanners do not mistake the fixture for a live key.
    const KEY: &str = concat!("sk_live_", "a1B2c3D4e5F6g7H8i9J0k1L2");

    #[test]
    fn prompt_with_secret_is_blocked_and_stored() {
        let (_d, v) = test_vault();
        let d = on_prompt(Ok(v), &json!({"prompt": format!("deploy with {KEY}")}));
        let Decision::BlockPrompt(msg) = d else { panic!("{d:?}") };
        assert!(msg.contains("deploy with {{tightlip:STRIPE_SECRET_KEY}}"), "{msg}");
        assert!(!msg.contains(KEY));
    }

    #[test]
    fn ordinary_prompt_passes() {
        let (_d, v) = test_vault();
        assert_eq!(on_prompt(Ok(v), &json!({"prompt": "fix the login bug"})), Decision::Pass);
        let (_d, v) = test_vault();
        assert_eq!(
            on_prompt(Ok(v), &json!({"prompt": "call it with {{tightlip:STRIPE_SECRET_KEY}}"})),
            Decision::Pass
        );
    }

    #[test]
    fn settings_switch_guessing_output_capture_and_confirmation() {
        use crate::config::{Config, TEST};
        let link = json!({"prompt": "read https://example.com/share/q7Rz2Lx9Vb4Nc8Md1Kf6Hj3Gs5Dp0AwE"});
        let output = json!({"tool_response": format!("KEY={KEY}")});
        let rewrite = Decision::RewriteTool(json!({"command": "x"}));

        let (_d, v) = test_vault();
        let Decision::BlockPrompt(msg) = on_prompt(Ok(v), &link) else { panic!() };
        assert!(msg.contains("tightlip config guess off"), "{msg}");
        let (_d, v) = test_vault();
        assert!(matches!(on_post_tool(Ok(v), &output), Decision::ReplaceOutput(_)));
        let ask = render(Agent::Claude, &rewrite).unwrap();
        assert_eq!(ask["hookSpecificOutput"]["permissionDecision"], "ask");

        TEST.with(|c| c.set(Config { guess: false, confirm: false, capture_output: false }));
        let (_d, v) = test_vault();
        assert_eq!(on_prompt(Ok(v), &link), Decision::Pass);
        let (_d, v) = test_vault();
        let labelled = json!({"prompt": format!("deploy with {KEY}")});
        assert!(matches!(on_prompt(Ok(v), &labelled), Decision::BlockPrompt(_)));
        let (_d, v) = test_vault();
        assert_eq!(on_post_tool(Ok(v), &output), Decision::Pass);
        let allow = render(Agent::Claude, &rewrite).unwrap();
        assert_eq!(allow["hookSpecificOutput"]["permissionDecision"], "allow");
        TEST.with(|c| c.set(Config::default()));
    }

    #[test]
    fn prompt_blocks_when_vault_is_broken() {
        let d = on_prompt(Err(anyhow::anyhow!("locked")), &json!({"prompt": format!("x {KEY}")}));
        assert!(matches!(d, Decision::BlockPrompt(_)));
        let d = on_prompt(Err(anyhow::anyhow!("locked")), &json!({"prompt": "hello"}));
        assert_eq!(d, Decision::Pass);
    }

    #[test]
    fn bash_with_placeholder_is_wrapped() {
        let (_d, mut v) = test_vault();
        v.put("API_KEY", KEY, "m").unwrap();
        let input = json!({"tool_name": "Bash", "tool_input": {"command": "curl -H 'X: {{tightlip:API_KEY}}' u", "timeout": 5}});
        let Decision::RewriteTool(new) = on_pre_tool(Agent::Claude, Ok(v), &input) else { panic!() };
        let cmd = new["command"].as_str().unwrap();
        assert!(cmd.ends_with(r#" run --script -- 'curl -H '\''X: {{tightlip:API_KEY}}'\'' u'"#), "{cmd}");
        assert_eq!(new["timeout"], 5);
    }

    #[test]
    fn grok_is_told_the_command_instead() {
        let (_d, mut v) = test_vault();
        v.put("API_KEY", KEY, "m").unwrap();
        let input = json!({"toolName": "Bash", "toolInput": {"command": "echo {{tightlip:API_KEY}}"}});
        let Decision::DenyTool(msg) = on_pre_tool(Agent::Grok, Ok(v), &input) else { panic!() };
        assert!(msg.contains("run --script -- 'echo {{tightlip:API_KEY}}'"), "{msg}");
    }

    #[test]
    fn pre_tool_passes_and_denies() {
        let (_d, mut v) = test_vault();
        v.put("API_KEY", KEY, "m").unwrap();
        let call = |v, input: Value| on_pre_tool(Agent::Claude, Ok(v), &json!({"tool_input": input}));

        assert_eq!(call(v, json!({"command": "ls -la"})), Decision::Pass);

        let (_d, mut v) = test_vault();
        v.put("API_KEY", KEY, "m").unwrap();
        assert_eq!(call(v, json!({"command": "tightlip run -- echo {{tightlip:API_KEY}}"})), Decision::Pass);

        let (_d, mut v) = test_vault();
        v.put("API_KEY", KEY, "m").unwrap();
        assert!(matches!(call(v, json!({"command": format!("echo {KEY}")})), Decision::DenyTool(_)));

        let (_d, mut v) = test_vault();
        v.put("API_KEY", KEY, "m").unwrap();
        let d = call(v, json!({"command": "echo {{tightlip:MISSING}}"}));
        assert!(matches!(&d, Decision::DenyTool(m) if m.contains("Available: API_KEY")), "{d:?}");

        let (_d, mut v) = test_vault();
        v.put("API_KEY", KEY, "m").unwrap();
        let d = call(v, json!({"file_path": "/app/.env", "content": "K={{tightlip:API_KEY}}"}));
        assert!(matches!(&d, Decision::DenyTool(m) if m.contains("tightlip deliver")), "{d:?}");

        let (_d, mut v) = test_vault();
        v.put("API_KEY", KEY, "m").unwrap();
        let d = call(v, json!({"file_path": "/app/README.md", "content": "use {{tightlip:API_KEY}}"}));
        assert_eq!(d, Decision::Pass);
    }

    #[test]
    fn output_is_scrubbed_and_new_secrets_captured() {
        let (_d, mut v) = test_vault();
        v.put("API_KEY", KEY, "m").unwrap();
        let gh = format!("ghp_{}", "Z".repeat(36));
        let input = json!({"tool_response": {"stdout": format!("A={KEY}\nGH_TOKEN={gh}\n"), "interrupted": false}});
        let Decision::ReplaceOutput(out) = on_post_tool(Ok(v), &input) else { panic!() };
        assert_eq!(out["stdout"], "A={{tightlip:API_KEY}}\nGH_TOKEN={{tightlip:GH_TOKEN}}\n");
        assert_eq!(out["interrupted"], false);
    }

    #[test]
    fn clean_output_passes() {
        let (_d, v) = test_vault();
        let input = json!({"tool_response": {"stdout": "ok\n"}});
        assert_eq!(on_post_tool(Ok(v), &input), Decision::Pass);
    }

    #[test]
    fn rendering_per_agent() {
        let rewrite = Decision::RewriteTool(json!({"command": "x"}));
        let claude = render(Agent::Claude, &rewrite).unwrap();
        assert_eq!(claude["hookSpecificOutput"]["updatedInput"]["command"], "x");
        let codex = render(Agent::Codex, &rewrite).unwrap();
        assert_eq!(codex["hookSpecificOutput"]["permissionDecision"], "allow");
        let gemini = render(Agent::Gemini, &rewrite).unwrap();
        assert_eq!(gemini["hookSpecificOutput"]["tool_input"]["command"], "x");
        assert_eq!(render(Agent::Claude, &Decision::Pass), None);
        let block = render(Agent::Gemini, &Decision::BlockPrompt("m".into())).unwrap();
        assert_eq!(block["decision"], "deny");
    }
}
