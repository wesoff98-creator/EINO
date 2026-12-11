#!/bin/sh
# Push this tree to the public repo, using the vault file and nothing else.
# The token is read from a 0600 file into an askpass helper for the length of the
# push: it is never in the remote URL, never in .git/config, never printed.
set -eu
REPO=${REPO:-wesoff98-creator/eino}
VAULT_USER=${VAULT_USER:-/home/sandbox/.vault/github-token-for-eino-repo-8ce29f/username}
VAULT_TOKEN=${VAULT_TOKEN:-/home/sandbox/.vault/github-token-for-eino-repo-8ce29f/password}
[ -r "$VAULT_TOKEN" ] || { echo "push-repo: no token file at $VAULT_TOKEN" >&2; exit 1; }
USER=$(cat "$VAULT_USER")
# One API call before git: a dead token reads as "invalid username or token" from
# git, which is the same message a dozen other things produce. Checking here means
# a stale vault value never reaches the push.
CODE=$(curl -s -o /dev/null -w '%{http_code}' -m 15 -H "Authorization: Bearer $(cat "$VAULT_TOKEN")" https://api.github.com/user)
[ "$CODE" = "200" ] || { echo "push-repo: the stored token is not accepted by GitHub (GET /user returned $CODE); refresh the vault entry before pushing" >&2; exit 1; }
ASKPASS=$(mktemp)
chmod 700 "$ASKPASS"
cat >"$ASKPASS" <<'AP'
#!/bin/sh
case "$1" in
  *Username*) cat "$VAULT_USER" ;;
  *Password*) cat "$VAULT_TOKEN" ;;
esac
AP
chmod 700 "$ASKPASS"
export VAULT_USER VAULT_TOKEN GIT_ASKPASS="$ASKPASS" GIT_TERMINAL_PROMPT=0
git remote remove origin 2>/dev/null || true
git remote add origin "https://github.com/$REPO.git"
git push -u origin main
rm -f "$ASKPASS"
echo "pushed to https://github.com/$REPO"
