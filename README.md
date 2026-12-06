# hush

Paste secrets into a terminal coding agent without the model ever seeing them.

hush swaps a pasted API key for a placeholder such as `{{hush:STRIPE_SECRET_KEY}}`
before the agent receives it, keeps the real value in your OS keychain, fills it
in when a command needs it, scrubs it from command output, and can deliver it
to a `.env` file or a cloud secret store on request.

> **Status: experimental.** Linux is the tested platform. macOS builds pass CI
> but have not been used with a real keychain or agent. Native Windows is not
> supported yet; use WSL. Only the Claude Code integration has been run against
> the real agent (see [Agent support](#agent-support)).

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/aicronic/hush/main/install.sh | sh
```

This downloads the binary for your platform (Linux or macOS, x86_64 or arm64)
from the latest release, checks its SHA-256, and puts it in `~/.local/bin`.
Or build from source: `cargo install --git https://github.com/aicronic/hush`.

## Quick start

```sh
hush install all              # set up every supported agent found on PATH
hush claude                   # start an agent through the paste wrapper
```

`hush install <agent> --dry-run` shows what would change. `hush uninstall <agent>` reverses it.

## How it works

| Layer | What it does |
|---|---|
| Paste wrapper (`hush <agent>`) | Runs the agent in a pseudo-terminal and replaces secrets in pasted text with placeholders before the agent reads them. Works with any terminal program. |
| Prompt hook | Backstop for secrets that were typed, or pasted without the wrapper: blocks the message, stores the secret, and shows the redacted text to resend. Removes the value from the agent's transcript and history afterwards. |
| Command hook | Rewrites a shell command containing a placeholder to `hush run --script -- '<command>'`, which fills in the value outside the model's view. |
| Output scrubbing | `hush run` and the output hook replace stored values (plain, base64, hex, URL-encoded, reversed) with placeholders. The output hook also captures tokens of known formats it has not seen before, for example when the agent reads a `.env` file. |
| Delivery | `hush deliver` writes a secret to its destination without printing it. |

## Agent support

| Agent | Setup | Paste swap | Prompt backstop | Command rewrite | Output scrub |
|---|---|---|---|---|---|
| Claude Code | plugin (hooks, MCP, skill) | wrapper | blocks | yes | yes |
| Codex CLI | hooks, MCP, `AGENTS.md` | wrapper | blocks | yes | yes (replaces the result) |
| Gemini CLI | extension (hooks, MCP, `GEMINI.md`) | wrapper | blocks | yes | yes (replaces the result) |
| opencode | plugin, `AGENTS.md` | wrapper, plus the plugin rewrites the prompt | rewrites | yes | yes (0.x/1.x plugin) |
| Grok Build | hooks, MCP | wrapper | blocks | model is told the wrapped command | `hush run` only |
| Groq Code CLI | `.groq/context.md` | wrapper | none | model follows instructions | `hush run` only |
| Aider | `--read` instructions file | wrapper | none | model follows instructions | `hush run` only |
| Anything else | `hush wrap -- <command>` | wrapper | none | none | `hush run` only |

What has been run against the real agent: the Claude Code plugin (prompt block,
transcript cleanup, command rewrite, output scrub). The opencode 0.x plugin was
exercised in Node with simulated hook calls. The Codex, Gemini, Grok Build and
opencode 2.x integrations are written to those agents' published hook
documentation and have not been run against them.

Claude Code can also install the plugin from this repository as a marketplace:
`claude plugin marketplace add aicronic/hush` then `claude plugin install hush@hush`
(this variant expects `hush` on `PATH`).

## Commands

```
hush add NAME                 store a secret (hidden prompt, or piped stdin)
hush list                     names only
hush rm NAME
hush reveal NAME              prints the value, to an interactive terminal only
hush run [-s NAME] -- cmd     run with secrets filled in and output scrubbed
hush run --script -- '...'    same, for a shell script containing placeholders
hush deliver NAME --to ...    put a secret somewhere (see below)
hush sweep [paths]            overwrite stored values found in agent transcripts
hush redact / hush scrub      stdin filters
```

### Delivery targets

```sh
hush deliver STRIPE_SECRET_KEY --to dotenv                       # ./.env, created 0600
hush deliver STRIPE_SECRET_KEY --to dotenv --file apps/api/.env --as STRIPE_KEY
hush deliver STRIPE_SECRET_KEY --to cloudflare --project my-worker   # wrangler secret put
hush deliver STRIPE_SECRET_KEY --to cloudflare-pages --project my-site
hush deliver DEPLOY_TOKEN --to github --repo owner/repo           # gh secret set
hush deliver API_KEY --to vercel --environment production
hush deliver API_KEY --to fly --project my-app
hush deliver TLS_KEY --to file --file certs/server.key
hush deliver API_KEY --to exec -- kubectl create secret generic api --from-file=key=/dev/stdin
```

Provider targets call that provider's own CLI (`wrangler`, `gh`, `vercel`, `fly`)
and pass the value on stdin. `exec` covers everything else. Agents reach the
same feature through the `secret_deliver` MCP tool or the `hush deliver` command.

## What this does and does not protect

Protected: the value does not reach the model provider, the model's context, or
the agent's transcript, as long as it entered through the wrapper or was caught
by a hook.

Not protected:

- **A model that uses a secret can leak it.** An agent allowed to run
  `hush run` can send the value to any host its shell can reach. hush does not
  restrict where a secret is used. Review commands that use secrets; in Claude
  Code they ask for approval by default (`HUSH_PERMISSION=allow` turns that off).
- **Output scrubbing is best effort.** It matches the value and common
  encodings. A command that transforms the value another way (splitting it,
  encrypting it, embedding it mid-string before base64) defeats it.
- **Detection is heuristic.** Known token formats are reliable. Other values
  are caught by `name = value` patterns and entropy, which can miss a secret or
  flag something harmless. `hush add NAME` stores anything explicitly;
  `hush rm NAME` undoes a false positive.
- **Typed secrets on agents without a prompt hook** (Groq Code CLI, Aider) are
  only caught when they arrive as a paste.
- **Hooks that fail open.** Codex and Gemini let an action through if a hook
  errors. Codex ignores hooks until you approve them with `/hooks`.

## Storage

Values are kept in the OS keychain (macOS Keychain, Windows Credential Manager,
Secret Service on Linux). Without one, hush falls back to a `0600` file and
says so. `HUSH_BACKEND=file|keyring` forces a choice and `HUSH_HOME` moves the
data directory.

The paste wrapper needs macOS or Linux.

## Development

```sh
cargo test
hush adapters .     # regenerate adapters/ and the marketplace manifest
```

To release: bump `version` in `Cargo.toml`, commit, then push a matching tag
(`git tag v0.2.0 && git push origin v0.2.0`). The release workflow builds the
binaries and publishes them with checksums.
