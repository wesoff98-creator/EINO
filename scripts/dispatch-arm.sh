#!/bin/sh
# Dispatch the arm workflow on the default branch and print the run URL.
set -eu
REPO=${REPO:-wesoff98-creator/eino}
VAULT_TOKEN=${VAULT_TOKEN:-/home/sandbox/.vault/github-token-for-eino-repo-8ce29f/password}
T=$(cat "$VAULT_TOKEN")
curl -s -m 25 -X POST -H "Authorization: Bearer $T" -H "Accept: application/vnd.github+json" \
  -d '{"ref":"main"}' "https://api.github.com/repos/$REPO/actions/workflows/eino-arm.yml/dispatches" -o /tmp/dispatch.out -w 'dispatch http %{http_code}\n'
sleep 3
curl -s -m 20 -H "Authorization: Bearer $T" "https://api.github.com/repos/$REPO/actions/runs?per_page=1" \
  | python3 -c "import json,sys; d=json.load(sys.stdin); r=(d.get('workflow_runs') or [{}])[0]; print('run:', r.get('html_url','none'), '| status:', r.get('status'), '| event:', r.get('event'))"
