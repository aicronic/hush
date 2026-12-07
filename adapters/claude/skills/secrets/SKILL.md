---
name: secrets
description: How to use, store and deliver API keys, tokens and passwords with tightlip placeholders such as {{tightlip:NAME}}. Use whenever a task involves a secret, a .env file, or setting a secret in Cloudflare, GitHub, Vercel or Fly.
---

# Secrets (tightlip)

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
