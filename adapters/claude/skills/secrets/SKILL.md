---
name: secrets
description: How to use, store and deliver API keys, tokens and passwords with hush placeholders such as {{hush:NAME}}. Use whenever a task involves a secret, a .env file, or setting a secret in Cloudflare, GitHub, Vercel or Fly.
---

# Secrets (hush)

Secret values in this session are replaced by placeholders such as {{hush:STRIPE_SECRET_KEY}}. You never see the real value and you do not need it.

- Use a secret in a shell command by writing the placeholder where the value goes and running the command through hush:
  `hush run --script -- 'curl -H "Authorization: Bearer {{hush:STRIPE_SECRET_KEY}}" https://api.stripe.com/v1/balance'`
  or expose it as an environment variable: `hush run -s STRIPE_SECRET_KEY -- npm run deploy`
- `hush list` shows the stored names.
- When the user asks for a secret to be put somewhere, deliver it; never write a placeholder into a config or .env file yourself:
  - `hush deliver NAME --to dotenv [--file path/.env] [--as VAR]`
  - `hush deliver NAME --to cloudflare [--project <worker>] [--environment <env>]` (Workers secret, via wrangler)
  - `hush deliver NAME --to cloudflare-pages --project <project>`
  - `hush deliver NAME --to github [--repo owner/repo]`, `--to vercel [--environment production]`, `--to fly [--project <app>]`
  - `hush deliver NAME --to file --file <path>` (for keys and certificates)
  - `hush deliver NAME --to exec -- <command that reads the value on stdin>` (anything else)
- If the user wants to give you a new secret, they can paste it into the chat when the agent was started with `hush <agent>`, or run `hush add NAME` in their own terminal.
- Do not try to print, decode or transform a secret. Command output is scrubbed, and the value would be exposed to you for no benefit.
