#!/usr/bin/env sh
# Publish site/ to the Cloudflare Pages project "tightlip" (served at tightlip.aicronic.space).
# Needs CLOUDFLARE_API_TOKEN in the environment; with tightlip installed:
#   tightlip run -s CLOUDFLARE_API_TOKEN -- site/deploy.sh
set -e
cd "$(dirname "$0")"
npx --yes wrangler@4 pages deploy . --project-name tightlip --branch main --commit-dirty=true
