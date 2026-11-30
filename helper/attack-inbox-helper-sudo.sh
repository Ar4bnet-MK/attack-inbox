#!/usr/bin/env bash
# Attack Inbox (MK) — locked-down sudo entrypoint for psaadm / panel.
# Only allowlisted subcommands; IP args validated by Python helper.
set -euo pipefail

HELPER="/root/projects/attack-inbox/helper/attack-inbox-helper.py"
PYTHON="/usr/bin/python3"

if [[ ! -x "$PYTHON" ]]; then
  echo '{"ok":false,"error":"python3 missing"}' >&2
  exit 127
fi
if [[ ! -f "$HELPER" ]]; then
  echo '{"ok":false,"error":"helper missing"}' >&2
  exit 127
fi

if [[ $# -lt 1 ]]; then
  echo '{"ok":false,"error":"usage: attack-inbox-helper-sudo.sh <status|collect|list|unban|whitelist-add|whitelist-list> ..."}' >&2
  exit 2
fi

cmd="$1"
shift || true

case "$cmd" in
  status)
    exec "$PYTHON" "$HELPER" status
    ;;
  collect)
    # optional --dry-run only
    if [[ $# -eq 0 ]]; then
      exec "$PYTHON" "$HELPER" collect
    elif [[ $# -eq 1 && "$1" == "--dry-run" ]]; then
      exec "$PYTHON" "$HELPER" collect --dry-run
    else
      echo '{"ok":false,"error":"collect allows only optional --dry-run"}' >&2
      exit 2
    fi
    ;;
  list)
    # optional --limit N
    if [[ $# -eq 0 ]]; then
      exec "$PYTHON" "$HELPER" list
    elif [[ $# -eq 2 && "$1" == "--limit" && "$2" =~ ^[0-9]+$ ]]; then
      exec "$PYTHON" "$HELPER" list --limit "$2"
    else
      echo '{"ok":false,"error":"list allows only --limit N"}' >&2
      exit 2
    fi
    ;;
  unban)
    if [[ $# -eq 2 && "$1" == "--ip" ]]; then
      exec "$PYTHON" "$HELPER" unban --ip "$2"
    else
      echo '{"ok":false,"error":"unban requires --ip IP"}' >&2
      exit 2
    fi
    ;;
  whitelist-add)
    if [[ $# -eq 2 && "$1" == "--ip" ]]; then
      exec "$PYTHON" "$HELPER" whitelist-add --ip "$2"
    else
      echo '{"ok":false,"error":"whitelist-add requires --ip IP"}' >&2
      exit 2
    fi
    ;;
  rules-apply)
    if [[ $# -eq 0 ]]; then exec "$PYTHON" "$HELPER" rules-apply
    else echo '{"ok":false,"error":"bad rules-apply args"}' >&2; exit 2; fi ;;
  whitelist-seed)
    if [[ $# -eq 0 ]]; then exec "$PYTHON" "$HELPER" whitelist-seed
    else echo '{"ok":false,"error":"bad whitelist-seed args"}' >&2; exit 2; fi ;;
  whitelist-list)
    if [[ $# -eq 0 ]]; then
      exec "$PYTHON" "$HELPER" whitelist-list
    else
      echo '{"ok":false,"error":"whitelist-list takes no args"}' >&2
      exit 2
    fi
    ;;
  *)
    echo '{"ok":false,"error":"command not allowed"}' >&2
    exit 2
    ;;
esac
