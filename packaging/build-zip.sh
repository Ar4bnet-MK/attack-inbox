#!/usr/bin/env bash
# Build a Plesk extension zip from the scaffold (does NOT install).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VER="$(grep -oP '(?<=<version>)[^<]+' "$ROOT/extension/meta.xml" | head -1)"
OUT="$ROOT/packaging/attack-inbox-${VER}.zip"
STAGE="$(mktemp -d)"
cleanup() { rm -rf "$STAGE"; }
trap cleanup EXIT

mkdir -p "$STAGE/attack-inbox"
rsync -a --delete \
  --exclude '.git' \
  --exclude 'meta/' \
  --exclude 'attack-inbox-helper.py' \
  "$ROOT/extension/" "$STAGE/attack-inbox/"

# Bundle helper + Plesk callSbin entrypoint
mkdir -p "$STAGE/attack-inbox/sbin"
cp -a "$ROOT/helper/attack-inbox-helper.py" "$STAGE/attack-inbox/sbin/attack-inbox-helper.py"
cp -a "$ROOT/extension/sbin/ai-helper" "$STAGE/attack-inbox/sbin/ai-helper"
chmod 755 "$STAGE/attack-inbox/sbin/attack-inbox-helper.py" "$STAGE/attack-inbox/sbin/ai-helper"

rm -f "$OUT"
(cd "$STAGE" && zip -rq "$OUT" attack-inbox)
echo "Built: $OUT"
ls -lh "$OUT"
