//! Minimal MCP server over stdio. It lets an agent list secret names and
//! deliver a secret somewhere; it never returns a value.

use crate::deliver::{self, Delivery};
use crate::vault::{self, Vault};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

fn tools() -> Value {
    json!([
        {
            "name": "secret_list",
            "description": "List the names of the secrets stored in tightlip. Values are never returned. Refer to a secret as {{tightlip:NAME}}.",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "secret_deliver",
            "description": format!(
                "Put a stored secret where the user wants it, without revealing the value: a .env file, a file, a cloud secret store, or any command that reads the value on stdin. Only call this when the user asked for the secret to be placed there. Destinations: {}.",
                deliver::TARGETS
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Secret name, e.g. STRIPE_SECRET_KEY"},
                    "to": {"type": "string", "enum": ["dotenv", "file", "cloudflare", "cloudflare-pages", "github", "vercel", "fly", "exec"]},
                    "as": {"type": "string", "description": "Variable name at the destination. Defaults to the secret's name."},
                    "file": {"type": "string", "description": "dotenv/file: absolute path to write. dotenv defaults to .env in dir."},
                    "project": {"type": "string", "description": "cloudflare: Worker name. cloudflare-pages: project name (required). fly: app name."},
                    "environment": {"type": "string", "description": "cloudflare/github/vercel: environment name."},
                    "repo": {"type": "string", "description": "github: owner/repo. Defaults to the repository in dir."},
                    "dir": {"type": "string", "description": "Absolute path of the project directory to work in."},
                    "command": {"type": "array", "items": {"type": "string"}, "description": "exec: program and arguments; the secret is written to its stdin."}
                },
                "required": ["name", "to"]
            }
        }
    ])
}

fn call(name: &str, args: &Value) -> Result<String, String> {
    let vault = Vault::open().map_err(|e| format!("{e:#}"))?;
    match name {
        "secret_list" => {
            if vault.entries().is_empty() {
                return Ok("No secrets stored. The user can paste one into the chat (when the agent was started with `tightlip <agent>`) or run `tightlip add NAME` in their own terminal.".into());
            }
            Ok(vault
                .entries()
                .iter()
                .map(|(n, _)| {
                    let kind = vault.kind_of(n);
                    match crate::detect::hint(&kind) {
                        Some(hint) => format!("{} ({kind}): {hint}", vault::placeholder(n)),
                        None => format!("{} ({kind})", vault::placeholder(n)),
                    }
                })
                .collect::<Vec<_>>()
                .join("\n"))
        }
        "secret_deliver" => {
            let secret = args
                .get("name")
                .and_then(Value::as_str)
                .ok_or("missing 'name'")?
                .to_string();
            let delivery: Delivery =
                serde_json::from_value(args.clone()).map_err(|e| format!("invalid arguments: {e}"))?;
            deliver::deliver(&vault, &secret, &delivery).map_err(|e| format!("{e:#}"))
        }
        other => Err(format!("unknown tool '{other}'")),
    }
}

/// Handle one JSON-RPC message; None for notifications.
pub fn handle(msg: &Value) -> Option<Value> {
    let id = msg.get("id")?.clone();
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    let result = match method {
        "initialize" => json!({
            "protocolVersion": params.get("protocolVersion").and_then(Value::as_str).unwrap_or("2025-06-18"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "tightlip", "version": env!("CARGO_PKG_VERSION")},
            "instructions": crate::install::INSTRUCTIONS
        }),
        "ping" => json!({}),
        "tools/list" => json!({"tools": tools()}),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match call(name, &args) {
                Ok(text) => json!({"content": [{"type": "text", "text": text}], "isError": false}),
                Err(text) => json!({"content": [{"type": "text", "text": text}], "isError": true}),
            }
        }
        _ => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32601, "message": format!("method not found: {method}")}
            }))
        }
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

pub fn serve() -> anyhow::Result<()> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => handle(&msg),
            Err(e) => Some(json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {"code": -32700, "message": format!("parse error: {e}")}
            })),
        };
        if let Some(reply) = reply {
            writeln!(stdout, "{reply}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_and_tool_listing() {
        let init = handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})).unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
        assert!(handle(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).is_none());
        let list = handle(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})).unwrap();
        let names: Vec<&str> = list["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["secret_list", "secret_deliver"]);
        let bad = handle(&json!({"jsonrpc": "2.0", "id": 3, "method": "nope"})).unwrap();
        assert_eq!(bad["error"]["code"], -32601);
    }
}
