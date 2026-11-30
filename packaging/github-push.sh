#!/usr/bin/env bash
# Push local commits to GitHub using secrets/github.pat (never committed).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
TOKEN_FILE="$ROOT/secrets/github.pat"
ASKPASS="$ROOT/secrets/git-askpass.sh"
REMOTE_URL="https://github.com/Ar4bnet-MK/attack-inbox.git"

if [[ ! -r "$TOKEN_FILE" ]]; then
  echo "Create $TOKEN_FILE with a GitHub PAT (repo scope), chmod 600."
  echo "Generate at: https://github.com/settings/tokens/new?scopes=repo&description=attack-inbox-upload"
  exit 1
fi
chmod 600 "$TOKEN_FILE" 2>/dev/null || true
chmod 700 "$ASKPASS"

git remote remove origin 2>/dev/null || true
git remote add origin "$REMOTE_URL"
git remote set-url origin "$REMOTE_URL"

export GIT_ASKPASS="$ASKPASS"
export GIT_TERMINAL_PROMPT=0
# username/password come from askpass (token as password)
git -c credential.helper= push -u origin HEAD:main "$@"
echo "Pushed to $REMOTE_URL"
git status -sb
git log -3 --oneline
