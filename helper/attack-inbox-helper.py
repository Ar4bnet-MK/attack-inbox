#!/usr/bin/env python3
"""
Attack Inbox helper (MK) — privileged CLI scaffold.

Safe to run manually for development. Production will call this via sudoers
from the Plesk extension (not installed yet).

Commands:
  collect [--dry-run]   Gather events from Fail2ban / CrowdSec / ModSecurity
  list [--limit N]      List stored events
  unban --ip IP         Attempt unban in Fail2ban + CrowdSec
  whitelist-add --ip IP Add IP to GLOBAL allowlist (Fail2ban + CrowdSec)
  whitelist-list        Show allowlist
  whitelist-seed        Import existing trusted IPs into allowlist
  rules-apply           Apply enabled auto-response rules
  status                Show source availability
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_DATA = Path("/usr/local/psa/var/modules/attack-inbox/data")
# Production (root): fixed data dir. Lab/non-root may override via ATTACK_INBOX_DATA.
if os.geteuid() == 0:
    DATA_DIR = _DEFAULT_DATA
else:
    DATA_DIR = Path(os.environ.get("ATTACK_INBOX_DATA") or _DEFAULT_DATA)
DB_PATH = DATA_DIR / "attack_inbox.db"
ALLOWLIST_PATH = DATA_DIR / "allowlist.txt"
CS_WHITELIST_PATH = Path("/etc/crowdsec/parsers/s02-enrich/attack-inbox-whitelist.yaml")
F2B_ALLOWLIST_PATH = Path("/etc/fail2ban/jail.d/00-attack-inbox-allowlist.local")
F2B_JAIL_LOCAL = Path("/etc/fail2ban/jail.local")
MODSEC_AUDIT_CANDIDATES = [
    Path("/var/log/modsec_audit.log"),
    Path("/var/log/httpd/modsec_audit.log"),
    Path("/var/log/nginx/modsec_audit.log"),
    Path("/var/log/modsecurity/audit.log"),
]

SECTION_RE = re.compile(r"^--([0-9a-fA-F]+)-([ABCEFHIZ])--\s*$")
RULE_ID_RE = re.compile(r'\[id\s+"(\d+)"\]')
MSG_RE = re.compile(r'\[msg\s+"([^"]+)"\]')
DATA_RE = re.compile(r'\[data\s+"([^"]+)"\]')
SEV_RE = re.compile(r'\[severity\s+"([^"]+)"\]')
UA_RE = re.compile(r'(?i)^user-agent:\s*(.*)$')
IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def safe_outbound_url(url: str, *, require_https: bool = True) -> tuple[bool, str]:
    """Block SSRF to loopback / link-local / private hosts for admin-configured URLs."""
    try:
        p = urlparse((url or "").strip())
    except Exception:
        return False, "invalid url"
    if require_https:
        if p.scheme != "https":
            return False, "scheme must be https"
    elif p.scheme not in ("http", "https"):
        return False, "scheme must be http or https"
    host = (p.hostname or "").strip().lower()
    if not host:
        return False, "missing host"
    if host in ("localhost", "metadata.google.internal", "metadata") or host.endswith(".localhost"):
        return False, "blocked host"
    try:
        infos = socket.getaddrinfo(host, p.port or (443 if p.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except Exception as exc:
        return False, f"dns failed: {exc}"[:120]
    if not infos:
        return False, "dns returned no addresses"
    for info in infos:
        ip = info[4][0]
        try:
            obj = ipaddress.ip_address(ip)
        except Exception:
            continue
        if (
            obj.is_private
            or obj.is_loopback
            or obj.is_link_local
            or obj.is_reserved
            or obj.is_multicast
            or obj.is_unspecified
        ):
            return False, f"blocked address {ip}"
    return True, "ok"


def safe_urlopen(url: str, data=None, headers: dict | None = None, timeout: float = 8, method: str | None = None):
    """Validate URL then open with redirects disabled and response size capped."""
    import urllib.error
    import urllib.request

    ok, why = safe_outbound_url(url, require_https=True)
    if not ok:
        raise ValueError(f"url blocked: {why}")

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: N802
            raise urllib.error.HTTPError(
                req.full_url, code, f"redirect blocked to {newurl}", headers, fp
            )

    req = urllib.request.Request(
        url,
        data=data,
        headers=headers or {"User-Agent": "AttackInbox/MK"},
        method=method,
    )
    opener = urllib.request.build_opener(NoRedirect)
    return opener.open(req, timeout=timeout)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_ip(value: str) -> str:
    """Accept a single IP (v4/v6). Reject anything else."""
    raw = (value or "").strip()
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError as exc:
        raise SystemExit(json.dumps({"ok": False, "error": f"invalid ip: {raw}"})) from exc


def is_publicish_ip(ip: str) -> bool:
    try:
        obj = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (
        obj.is_loopback
        or obj.is_private
        or obj.is_link_local
        or obj.is_multicast
        or obj.is_unspecified
        or obj.is_reserved
    )


def parse_modsec_ts(token: str) -> str:
    """Parse [26/Nov/2026:01:13:03.322456 +0200] -> UTC ISO."""
    try:
        inner = token.strip()
        if inner.startswith("[") and inner.endswith("]"):
            inner = inner[1:-1]
        # Drop fractional seconds for strptime simplicity
        if "." in inner:
            date_part, rest = inner.split(".", 1)
            # rest like 322456 +0200
            frac_and_tz = rest.split(" ", 1)
            tz = frac_and_tz[1] if len(frac_and_tz) == 2 else "+0000"
            inner = f"{date_part} {tz}"
        dt = datetime.strptime(inner, "%d/%b/%Y:%H:%M:%S %z")
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return utc_now()


def ensure_data():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(DATA_DIR, 0o700)
    except Exception:
        pass
    if not ALLOWLIST_PATH.exists():
        ALLOWLIST_PATH.write_text("# Attack Inbox allowlist (one IP or CIDR per line)\n", encoding="utf-8")
    try:
        os.chmod(ALLOWLIST_PATH, 0o600)
    except Exception:
        pass
    # Create DB file before connect so we can chmod it
    if not DB_PATH.exists():
        DB_PATH.touch()
    try:
        os.chmod(DB_PATH, 0o600)
    except Exception:
        pass
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute("PRAGMA busy_timeout=5000")
    except Exception:
        pass
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            source TEXT NOT NULL,
            action TEXT NOT NULL,
            ip TEXT,
            reason TEXT,
            target TEXT,
            engine_ref TEXT,
            status TEXT DEFAULT 'active',
            raw TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS idx_events_dedupe
        ON events(source, engine_ref, ip, reason)
        """
    )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            actor TEXT,
            action TEXT NOT NULL,
            ip TEXT,
            detail TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS mutes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            until_ts TEXT NOT NULL,
            reason TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            note TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def run_cmd(cmd: list[str], timeout: int = 20) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout or "", p.stderr or ""
    except FileNotFoundError:
        return 127, "", f"not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"


def which(name: str) -> bool:
    code, _, _ = run_cmd(["bash", "-lc", f"command -v {name}"])
    return code == 0


def summarize_raw(raw: str | None, limit: int = 320) -> str:
    if not raw:
        return ""
    for line in str(raw).splitlines():
        s = line.strip()
        if s.lower().startswith("message:"):
            return s[:limit]
    return " ".join(str(raw).split())[:limit]


def status_cmd(_: argparse.Namespace) -> int:
    info = {
        "brand": "MK",
        "product": "Attack Inbox",
        "data_dir": str(DATA_DIR),
        "db": str(DB_PATH),
        "sources": {
            "fail2ban": which("fail2ban-client"),
            "crowdsec": which("cscli"),
            "modsecurity_audit_log": next((str(p) for p in MODSEC_AUDIT_CANDIDATES if p.exists()), None),
        },
    }
    print(json.dumps(info, indent=2))
    return 0


def insert_event(conn: sqlite3.Connection, event: dict, dry_run: bool) -> bool:
    if dry_run:
        print(json.dumps(event, ensure_ascii=False))
        return True
    try:
        before = conn.total_changes
        conn.execute(
            """
            INSERT OR IGNORE INTO events
            (ts, source, action, ip, reason, target, engine_ref, status, raw, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.get("ts") or utc_now(),
                event["source"],
                event.get("action") or "ban",
                event.get("ip"),
                event.get("reason"),
                event.get("target"),
                event.get("engine_ref"),
                event.get("status") or "active",
                event.get("raw"),
                utc_now(),
            ),
        )
        return conn.total_changes > before
    except sqlite3.Error as exc:
        print(f"db error: {exc}", file=sys.stderr)
        return False


def collect_fail2ban(conn: sqlite3.Connection, dry_run: bool) -> int:
    count = 0
    code, out, err = run_cmd(["fail2ban-client", "status"])
    if code != 0:
        print(f"[fail2ban] unavailable: {err.strip() or out.strip()}", file=sys.stderr)
        return 0
    jails = []
    for line in out.splitlines():
        if "Jail list:" in line:
            part = line.split(":", 1)[1].strip()
            jails = [j.strip() for j in part.replace(",", " ").split() if j.strip()]
    for jail in jails:
        c2, o2, e2 = run_cmd(["fail2ban-client", "status", jail])
        if c2 != 0:
            continue
        banned = []
        for line in o2.splitlines():
            if "Banned IP list:" in line:
                banned = line.split(":", 1)[1].strip().split()
        for ip in banned:
            insert_event(
                conn,
                {
                    "ts": utc_now(),
                    "source": "fail2ban",
                    "action": "ban",
                    "ip": ip,
                    "reason": f"jail:{jail}",
                    "target": jail,
                    "engine_ref": f"fail2ban:{jail}:{ip}",
                    "status": "active",
                    "raw": o2[-2000:],
                },
                dry_run,
            )
            count += 1
    return count


def flatten_crowdsec_decisions(data):
    """cscli decisions list -o json may return flat decisions OR alert wrappers."""
    if not isinstance(data, list):
        return []
    flat = []
    for item in data:
        if not isinstance(item, dict):
            continue
        # Flat decision row
        if item.get("value") is not None and ("scope" in item or "type" in item) and "decisions" not in item:
            flat.append(item)
            continue
        # Alert wrapper with nested decisions (CrowdSec 1.8+)
        nested = item.get("decisions") or []
        if isinstance(nested, list) and nested:
            for d in nested:
                if not isinstance(d, dict):
                    continue
                row = dict(d)
                row.setdefault("created_at", item.get("created_at") or item.get("start_at"))
                row.setdefault("scenario", d.get("scenario") or item.get("scenario"))
                flat.append(row)
            continue
        # Fallback: source_ip in alert.source
        src = item.get("source") if isinstance(item.get("source"), dict) else {}
        ip = src.get("ip") or src.get("value")
        if ip:
            flat.append({
                "id": item.get("id"),
                "scope": "Ip",
                "value": ip,
                "type": "ban",
                "scenario": item.get("scenario") or "alert",
                "origin": "crowdsec",
                "created_at": item.get("created_at"),
            })
    return flat


def extract_crowdsec_ip(decision: dict) -> str | None:
    scope = str(decision.get("scope") or "").lower()
    value = str(decision.get("value") or "").strip()
    if scope in {"ip", "range"} and value:
        # raw format sometimes "Ip:1.2.3.4"
        if ":" in value and not value.count(":") > 1:
            # careful: IPv6 has many colons; IPv4 tagged as Ip:x.x.x.x only in raw CSV
            pass
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            if value.lower().startswith("ip:"):
                try:
                    return str(ipaddress.ip_address(value.split(":", 1)[1].strip()))
                except ValueError:
                    return value.split(":", 1)[1].strip() or None
            return value or None
    # Some payloads put IP only in value without scope
    if value:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return None
    return None


def collect_crowdsec(conn: sqlite3.Connection, dry_run: bool) -> int:
    count = 0
    code, out, err = run_cmd(["cscli", "decisions", "list", "-o", "json"])
    if code != 0:
        print(f"[crowdsec] unavailable: {err.strip() or out.strip()}", file=sys.stderr)
        return 0
    try:
        data = json.loads(out) if out.strip() else []
    except json.JSONDecodeError:
        print("[crowdsec] invalid json", file=sys.stderr)
        return 0
    for d in flatten_crowdsec_decisions(data):
        ip = extract_crowdsec_ip(d)
        insert_event(
            conn,
            {
                "ts": d.get("created_at") or utc_now(),
                "source": "crowdsec",
                "action": d.get("type") or "ban",
                "ip": ip,
                "reason": d.get("scenario") or d.get("reason") or "decision",
                "target": d.get("origin"),
                "engine_ref": f"crowdsec:{d.get('id') or ip or 'na'}",
                "status": "active",
                "raw": json.dumps(d)[:2000],
            },
            dry_run,
        )
        count += 1
    return count


def collect_modsec(conn: sqlite3.Connection, dry_run: bool) -> int:
    """
    Parse ModSecurity audit log entries (Plesk/Apache style).

    Section A: [ts] unique_id client_ip client_port server_ip server_port
    Section B: request headers (Host, X-Real-IP for nginx front)
    Section H: Message / rule id / msg (deny details)
    """
    path = next((p for p in MODSEC_AUDIT_CANDIDATES if p.exists()), None)
    if not path:
        print("[modsecurity] audit log not found (ok for scaffold)", file=sys.stderr)
        return 0
    # Incremental read: track offset; bounded tail for first run / rotation
    offset_file = DATA_DIR / "modsec_audit.offset"
    max_bytes = 400_000
    try:
        size = path.stat().st_size
        start = 0
        if offset_file.exists():
            try:
                prev = int(offset_file.read_text(encoding="utf-8").strip() or "0")
                if 0 <= prev <= size:
                    start = prev
                # else: rotated/truncated — start near end
                elif prev > size:
                    start = max(0, size - max_bytes)
            except Exception:
                start = max(0, size - max_bytes)
        else:
            start = max(0, size - max_bytes)
        read_len = min(max_bytes, max(0, size - start))
        with path.open("rb") as fh:
            fh.seek(start)
            raw = fh.read(read_len)
        data = raw.decode("utf-8", errors="ignore")
        try:
            offset_file.write_text(str(start + len(raw)), encoding="utf-8")
            os.chmod(offset_file, 0o600)
        except Exception:
            pass
    except OSError as exc:
        print(f"[modsecurity] read error: {exc}", file=sys.stderr)
        return 0

    entries: dict[str, dict] = {}
    order: list[str] = []
    current_id: str | None = None
    current_sec: str | None = None

    for line in data.splitlines():
        m = SECTION_RE.match(line)
        if m:
            current_id, current_sec = m.group(1), m.group(2)
            if current_id not in entries:
                entries[current_id] = {
                    "id": current_id,
                    "ts": None,
                    "client_ip": None,
                    "x_real_ip": None,
                    "host": None,
                    "method": None,
                    "uri": None,
                    "unique_id": None,
                    "rule_id": None,
                    "msg": None,
                    "denied": False,
                    "h_lines": [],
                    "ua": None,
                    "matched": None,
                    "severity": None,
                }
                order.append(current_id)
            continue
        if not current_id or not current_sec:
            continue
        e = entries[current_id]
        if current_sec == "A":
            # [26/Nov/2026:01:13:03.322456 +0200] uniq client_ip port server_ip sport
            parts = line.split()
            if len(parts) >= 5 and parts[0].startswith("["):
                # timestamp may be "[date:time.frac" "+0200]" as two tokens
                if parts[0].startswith("[") and not parts[0].endswith("]"):
                    ts_token = parts[0] + " " + parts[1]
                    rest = parts[2:]
                else:
                    ts_token = parts[0]
                    rest = parts[1:]
                e["ts"] = parse_modsec_ts(ts_token)
                if len(rest) >= 2:
                    e["unique_id"] = rest[0]
                    e["client_ip"] = rest[1]
        elif current_sec == "B":
            if not e["method"]:
                req = line.strip().split(" ", 2)
                if len(req) >= 2 and req[0] in {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"}:
                    e["method"] = req[0]
                    e["uri"] = req[1][:400]
            if line.lower().startswith("host:"):
                e["host"] = line.split(":", 1)[1].strip()[:200]
            if line.lower().startswith("x-real-ip:"):
                e["x_real_ip"] = line.split(":", 1)[1].strip()
            ua = UA_RE.match(line.strip())
            if ua and not e.get("ua"):
                e["ua"] = ua.group(1).strip()[:180]
        elif current_sec == "H":
            e["h_lines"].append(line)
            low = line.lower()
            if "access denied" in low or "action: intercepted" in low:
                e["denied"] = True
            rid = RULE_ID_RE.search(line)
            if rid and not e["rule_id"]:
                e["rule_id"] = rid.group(1)
            msg = MSG_RE.search(line)
            if msg and not e["msg"]:
                e["msg"] = msg.group(1)[:240]
            matched = DATA_RE.search(line)
            if matched and not e.get("matched"):
                e["matched"] = matched.group(1)[:200]
            sev = SEV_RE.search(line)
            if sev and not e.get("severity"):
                e["severity"] = sev.group(1)

    def _modsec_attr_ip(e: dict) -> str | None:
        """Prefer X-Real-IP only when connection IP looks like a local/proxy hop."""
        client = e.get("client_ip")
        xri = e.get("x_real_ip")
        chosen = client
        try:
            cobj = ipaddress.ip_address(client) if client else None
        except ValueError:
            cobj = None
        if xri and cobj is not None and (
            cobj.is_loopback or cobj.is_private or cobj.is_link_local
        ):
            try:
                chosen = str(ipaddress.ip_address(xri.strip()))
            except ValueError:
                chosen = client
        elif client:
            try:
                chosen = str(ipaddress.ip_address(client))
            except ValueError:
                chosen = client
        return chosen

    count = 0
    # Newest last in file; walk reverse and keep denies
    for eid in reversed(order):
        e = entries[eid]
        if not e["denied"]:
            continue
        ip = _modsec_attr_ip(e)
        msg = e.get("msg") or "ModSecurity deny"
        reason = msg
        if e.get("rule_id"):
            reason = f"id:{e['rule_id']} {msg}"
        if e.get("matched"):
            reason = f"{reason} [{e['matched']}]"
        method = e.get("method") or ""
        host = e.get("host") or ""
        uri = e.get("uri") or ""
        target = f"{method} {host}{uri}".strip() if (host or uri or method) else str(path)
        detail_bits = []
        if e.get("severity"):
            detail_bits.append(f"severity:{e['severity']}")
        if e.get("matched"):
            detail_bits.append(f"matched:{e['matched']}")
        if e.get("ua"):
            detail_bits.append(f"ua:{e['ua']}")
        raw_parts = list(e.get("h_lines") or [])
        if detail_bits:
            raw_parts = ["Details: " + " | ".join(detail_bits)] + raw_parts
        if method or host or uri:
            raw_parts = [f"Request: {method} {host}{uri}".strip()] + raw_parts
        engine_ref = f"modsec:{e.get('unique_id') or eid}:{e.get('rule_id') or 'na'}"
        insert_event(
            conn,
            {
                "ts": e.get("ts") or utc_now(),
                "source": "modsecurity",
                "action": "block",
                "ip": ip,
                "reason": reason[:350],
                "target": target[:400],
                "engine_ref": engine_ref,
                "status": "active",
                "raw": "\n".join(raw_parts)[:2500],
            },
            dry_run,
        )
        count += 1
        if count >= 100:
            break
    return count


def collect_cmd(args: argparse.Namespace) -> int:
    conn = ensure_data()
    dry = bool(args.dry_run)
    started = utc_now()
    totals = {
        "fail2ban": collect_fail2ban(conn, dry),
        "crowdsec": collect_crowdsec(conn, dry),
        "modsecurity": collect_modsec(conn, dry),
    }
    if not dry:
        conn.commit()
    webhooks = []
    if not dry:
        try:
            cur = conn.execute(
                "SELECT id, ts, source, action, ip, reason, status, target FROM events "
                "WHERE created_at >= ? AND action IN ('ban','blocked','deny') "
                "ORDER BY id DESC LIMIT 80",
                (started,),
            )
            for r in cur.fetchall():
                ev = {
                    "id": r[0], "ts": r[1], "source": r[2], "action": r[3],
                    "ip": r[4], "reason": r[5], "status": r[6], "target": r[7] or "",
                }
                tri = triage_event(ev)
                # always notify ban; also critical when triage says so
                webhooks.append(webhook_fire("ban", {"event_row": ev, "triage": tri}))
                if tri.get("label") == "critical":
                    webhooks.append(webhook_fire("critical", {"event_row": ev, "triage": tri}))
            # watched IP reappearance alerts
            try:
                webhooks.extend(watch_alert_on_new_events(started))
            except Exception as exc2:
                webhooks.append({"ok": False, "error": "watch_alert:" + str(exc2)[:160]})
        except Exception as exc:
            webhooks.append({"ok": False, "error": str(exc)[:200]})
    conn.close()
    applied = {"skipped": True}
    if not dry:
        try:
            class _N: pass
            applied_ns = _N()
            import io
            from contextlib import redirect_stdout
            buf = io.StringIO()
            with redirect_stdout(buf):
                rules_apply_cmd(applied_ns)
            try:
                applied = json.loads(buf.getvalue() or "{}")
            except Exception:
                applied = {"raw": buf.getvalue()[:300]}
        except Exception as exc:
            applied = {"ok": False, "error": str(exc)[:200]}
    fired = [w for w in webhooks if w.get("ok")]
    print(json.dumps({
        "ok": True, "collected": totals, "dry_run": dry,
        "rules_applied": applied,
        "webhooks_fired": len(fired),
        "webhooks": webhooks[:20],
    }, indent=2))
    return 0


def list_cmd(args: argparse.Namespace) -> int:
    conn = ensure_data()
    cur = conn.execute(
        "SELECT id, ts, source, action, ip, reason, status, target, raw FROM events ORDER BY id DESC LIMIT ?",
        (args.limit,),
    )
    muted = set()
    try:
        for mr in conn.execute("SELECT ip FROM mutes WHERE until_ts >= ?", (utc_now(),)).fetchall():
            muted.add(mr[0])
    except Exception:
        pass
    rows = []
    for r in cur.fetchall():
        if r[4] in muted:
            continue  # mute filter
        # safe_browse filter for modsecurity hosts
        if (r[2] or "") == "modsecurity":
            try:
                sb = _json_file("safe_browse.json", [])
                tgt = (r[7] or "").lower()
                skip = False
                for it in sb if isinstance(sb, list) else []:
                    dom = (it.get("domain") or "").lower()
                    if dom and dom in tgt and (it.get("until") or "") > utc_now():
                        skip = True
                        break
                if skip:
                    continue
            except Exception:
                pass
        raw = r[8] or ""
        source = r[2] or ""
        target = r[7] or ""
        detail = ""
        show_raw = ""
        if source == "modsecurity":
            detail = summarize_raw(raw, 420)
            show_raw = raw[:1200]
        elif source == "fail2ban":
            detail = target if target and not target.startswith("jail:") else (r[5] or "")
            show_raw = ""
        elif source == "crowdsec":
            # target currently stores origin; keep scenario in reason only
            detail = ""
            show_raw = ""
            if target.lower() in {"crowdsec", "cscli", "capi"}:
                target = ""
        else:
            detail = summarize_raw(raw, 240)
            show_raw = raw[:800] if raw else ""
        row = {
            "id": r[0],
            "ts": r[1],
            "source": source,
            "action": r[3],
            "ip": r[4],
            "reason": r[5],
            "status": r[6],
            "target": target,
            "detail": detail,
            "raw": show_raw,
        }
        try:
            row["triage"] = triage_event(row)
        except Exception:
            row["triage"] = None
        rows.append(row)
    conn.close()
    print(json.dumps(rows, indent=2))
    return 0


def unban_cmd(args: argparse.Namespace) -> int:
    ip = validate_ip(args.ip)
    results = {"ip": ip, "fail2ban": None, "crowdsec": None}
    # Fail2ban: unban in all jails
    code, out, _ = run_cmd(["fail2ban-client", "status"])
    if code == 0:
        jails = []
        for line in out.splitlines():
            if "Jail list:" in line:
                jails = [j.strip() for j in line.split(":", 1)[1].replace(",", " ").split() if j.strip()]
        fb = {}
        for jail in jails:
            c2, o2, e2 = run_cmd(["fail2ban-client", "set", jail, "unbanip", ip])
            fb[jail] = {"code": c2, "out": (o2 or e2).strip()[:200]}
        results["fail2ban"] = fb
    else:
        results["fail2ban"] = "unavailable"
    c3, o3, e3 = run_cmd(["cscli", "decisions", "delete", "--ip", ip, "-f"])
    results["crowdsec"] = {"code": c3, "out": (o3 or e3).strip()[:300]}
    conn = ensure_data()
    conn.execute(
        "UPDATE events SET status='unbanned' WHERE ip=? AND status='active'",
        (ip,),
    )
    conn.commit()
    conn.close()
    results["webhook"] = webhook_fire("unban", {"ip": ip, "results": {"fail2ban": bool(results.get("fail2ban")), "crowdsec": results.get("crowdsec")}})
    print(json.dumps(results, indent=2))
    return 0



def read_allowlist_items() -> list[str]:
    ensure_data()
    items = []
    for ln in ALLOWLIST_PATH.read_text(encoding="utf-8").splitlines():
        s = ln.strip()
        if s and not s.startswith("#"):
            items.append(s)
    return items


def normalize_ip_or_cidr(raw: str) -> str:
    raw = (raw or "").strip()
    try:
        if "/" in raw:
            return str(ipaddress.ip_network(raw, strict=False))
        return str(ipaddress.ip_address(raw))
    except ValueError as exc:
        raise SystemExit(json.dumps({"ok": False, "error": f"invalid ip/cidr: {raw}"})) from exc


def sync_crowdsec_allowlist(items: list[str]) -> dict:
    """Write dedicated CrowdSec whitelist parser (global)."""
    ips, cidrs = [], []
    for it in items:
        try:
            if "/" in it:
                cidrs.append(str(ipaddress.ip_network(it, strict=False)))
            else:
                ips.append(str(ipaddress.ip_address(it)))
        except ValueError:
            continue
    # Always keep loopback
    if "127.0.0.1/8" not in cidrs:
        cidrs.insert(0, "127.0.0.1/8")
    if "::1" not in ips:
        ips.append("::1")
    ips = sorted(set(ips))
    cidrs = sorted(set(cidrs), key=lambda x: (":" in x, x))
    body = [
        "name: attack-inbox/whitelist",
        'description: "Attack Inbox global allowlist by MK"',
        "whitelist:",
        '  reason: "Attack Inbox allowlist (global)"',
        "  ip:",
    ]
    for ip in ips:
        body.append(f'    - "{ip}"')
    body.append("  cidr:")
    for c in cidrs:
        body.append(f'    - "{c}"')
    body.append("")
    CS_WHITELIST_PATH.parent.mkdir(parents=True, exist_ok=True)
    CS_WHITELIST_PATH.write_text("\n".join(body), encoding="utf-8")
    # Reload CrowdSec (non-fatal)
    code, out, err = run_cmd(["systemctl", "reload", "crowdsec"])
    if code != 0:
        code2, out2, err2 = run_cmd(["systemctl", "restart", "crowdsec"])
        return {"path": str(CS_WHITELIST_PATH), "reload": code2, "detail": (out2 or err2)[:200]}
    return {"path": str(CS_WHITELIST_PATH), "reload": code, "detail": (out or err)[:200]}


def plesk_trusted_ips() -> set[str]:
    code, out, err = run_cmd(["plesk", "bin", "ip_ban", "--trusted"])
    if code != 0:
        return set()
    found = set()
    for line in out.splitlines():
        s = line.strip()
        if not s or s.lower().startswith("trusted ip"):
            continue
        try:
            if "/" in s:
                found.add(str(ipaddress.ip_network(s, strict=False)))
            else:
                found.add(str(ipaddress.ip_address(s)))
        except ValueError:
            continue
    return found


def sync_fail2ban_allowlist(items: list[str]) -> dict:
    """Sync via Plesk ip_ban (authoritative) + jail.d drop-in + runtime ignoreip."""
    # 1) Plesk trusted list (what Tools & Settings → Fail2Ban shows)
    already = plesk_trusted_ips()
    to_add = []
    for it in items:
        if it in {"127.0.0.1/8", "127.0.0.0/8", "::1"}:
            continue
        try:
            norm = str(ipaddress.ip_network(it, strict=False)) if "/" in it else str(ipaddress.ip_address(it))
        except ValueError:
            continue
        # Plesk list may store host as IP; compare both forms
        if norm not in already and it not in already:
            # For single hosts, prefer plain IP form for Plesk UI
            if "/" not in it:
                to_add.append(str(ipaddress.ip_address(it)))
            else:
                to_add.append(norm)
    plesk = {"added": [], "errors": []}
    # Batch in chunks to keep command line sane
    chunk = []
    for ip in to_add:
        chunk.append(ip)
        if len(chunk) >= 20:
            c, o, e = run_cmd([
                "plesk", "bin", "ip_ban", "--add-trusted", ";".join(chunk),
                "-description", "Attack Inbox allowlist",
            ])
            plesk["added"].extend(chunk if c == 0 else [])
            if c != 0:
                plesk["errors"].append((o or e)[:300])
            chunk = []
    if chunk:
        c, o, e = run_cmd([
            "plesk", "bin", "ip_ban", "--add-trusted", ";".join(chunk),
            "-description", "Attack Inbox allowlist",
        ])
        plesk["added"].extend(chunk if c == 0 else [])
        if c != 0:
            plesk["errors"].append((o or e)[:300])

    # 2) Persist jail.d drop-in merged with Plesk list + Attack Inbox
    base = list(plesk_trusted_ips())
    if F2B_JAIL_LOCAL.exists():
        for line in F2B_JAIL_LOCAL.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.strip().lower().startswith("ignoreip"):
                base.extend(line.split("=", 1)[1].split())
                break
    merged, seen = [], set()
    for tok in ["127.0.0.1/8", "::1", *base, *items]:
        if tok and tok not in seen:
            seen.add(tok)
            merged.append(tok)
    content = (
        "# Managed by Attack Inbox (MK) — global allowlist\n"
        "# Source of truth also synced via: plesk bin ip_ban --add-trusted\n"
        "[DEFAULT]\n"
        f"ignoreip = {' '.join(merged)}\n"
    )
    F2B_ALLOWLIST_PATH.parent.mkdir(parents=True, exist_ok=True)
    F2B_ALLOWLIST_PATH.write_text(content, encoding="utf-8")

    # 3) Runtime apply (immediate)
    code, out, _ = run_cmd(["fail2ban-client", "status"])
    applied = 0
    if code == 0:
        jails = []
        for line in out.splitlines():
            if "Jail list:" in line:
                jails = [j.strip() for j in line.split(":", 1)[1].replace(",", " ").split() if j.strip()]
        for jail in jails:
            for it in items:
                c2, o2, e2 = run_cmd(["fail2ban-client", "set", jail, "addignoreip", it])
                if c2 == 0:
                    applied += 1
    run_cmd(["fail2ban-client", "reload"])
    return {
        "path": str(F2B_ALLOWLIST_PATH),
        "count": len(merged),
        "runtime_ok": applied,
        "plesk_added": plesk["added"],
        "plesk_errors": plesk["errors"],
    }



def ip_in_cidr(ip: str, cidr: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        try:
            return str(ipaddress.ip_address(ip)) == str(ipaddress.ip_address(cidr))
        except ValueError:
            return False


def load_rules() -> list:
    path = DATA_DIR / "rules.json"
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def rules_apply_cmd(_: argparse.Namespace) -> int:
    """Apply enabled allowlist/unban rules against current active events / decisions."""
    rules = [r for r in load_rules() if r.get("enabled", True)]
    applied = []
    # From DB active events
    conn = ensure_data()
    cur = conn.execute(
        "SELECT DISTINCT ip, source FROM events WHERE status='active' AND ip IS NOT NULL AND ip != ''"
    )
    rows = cur.fetchall()
    conn.close()
    for ip, source in rows:
        for rule in rules:
            cidr = str(rule.get("cidr") or "")
            action = str(rule.get("action") or "allowlist")
            rsrc = str(rule.get("source") or "any").lower()
            if rsrc not in {"any", "", str(source).lower()}:
                continue
            if not ip_in_cidr(str(ip), cidr):
                continue
            if action == "allowlist":
                # reuse whitelist path
                class A: pass
                a = A(); a.ip = ip
                whitelist_add_cmd(a)
                applied.append({"ip": ip, "action": "allowlist", "rule": cidr})
            elif action == "unban":
                class A: pass
                a = A(); a.ip = ip
                unban_cmd(a)
                applied.append({"ip": ip, "action": "unban", "rule": cidr})
    print(json.dumps({"ok": True, "applied": applied, "rules": len(rules)}, indent=2))
    return 0


def whitelist_add_cmd(args: argparse.Namespace) -> int:
    ip = normalize_ip_or_cidr(args.ip)
    ensure_data()
    existing = read_allowlist_items()
    added = False
    if ip not in existing:
        with ALLOWLIST_PATH.open("a", encoding="utf-8") as fh:
            fh.write(ip + "\n")
        added = True
        existing.append(ip)

    # Immediate unban if currently blocked
    unban_results = None
    try:
        # reuse unban logic lightly
        class _A:
            pass
        a = _A()
        a.ip = ip if "/" not in ip else None
        if a.ip:
            # call internals without printing twice — duplicate minimal unban
            validate_ip(a.ip)
            run_cmd(["cscli", "decisions", "delete", "--ip", a.ip, "-f"])
            code, out, _ = run_cmd(["fail2ban-client", "status"])
            if code == 0:
                for line in out.splitlines():
                    if "Jail list:" in line:
                        for jail in [j.strip() for j in line.split(":", 1)[1].replace(",", " ").split() if j.strip()]:
                            run_cmd(["fail2ban-client", "set", jail, "unbanip", a.ip])
            unban_results = True
    except Exception:
        unban_results = False

    cs = sync_crowdsec_allowlist(existing)
    fb = sync_fail2ban_allowlist(existing)
    ms = sync_modsec_allowlist(existing)
    wh = {"skipped": True}
    if added:
        wh = webhook_fire("allowlist", {"ip": ip})
    print(json.dumps({
        "ok": True,
        "added": ip,
        "created": added,
        "scope": "global",
        "engines": ["fail2ban", "crowdsec", "modsecurity"],
        "path": str(ALLOWLIST_PATH),
        "crowdsec": cs,
        "fail2ban": fb,
        "modsecurity": ms,
        "unbanned": unban_results,
        "webhook": wh,
    }, indent=2))
    try:
        days = int(getattr(args, "days", 0) or 0)
        if days > 0 and "/" not in ip:
            rollback_add_on_whitelist(ip, days)
    except Exception:
        pass
    return 0


def whitelist_list_cmd(_: argparse.Namespace) -> int:
    items = read_allowlist_items()
    print(json.dumps({
        "items": items,
        "path": str(ALLOWLIST_PATH),
        "scope": "global",
        "engines": ["fail2ban", "crowdsec"],
        "count": len(items),
    }, indent=2))
    return 0


def whitelist_seed_cmd(_: argparse.Namespace) -> int:
    """Import existing Fail2ban/CrowdSec trusted IPs into Attack Inbox allowlist."""
    ensure_data()
    found = set(read_allowlist_items())
    # From jail.local
    if F2B_JAIL_LOCAL.exists():
        for line in F2B_JAIL_LOCAL.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.strip().lower().startswith("ignoreip"):
                for tok in line.split("=", 1)[1].split():
                    if tok not in {"127.0.0.1/8", "::1"}:
                        found.add(tok)
    # From existing mywhitelist.yaml
    mw = Path("/etc/crowdsec/parsers/s02-enrich/mywhitelist.yaml")
    if mw.exists():
        for line in mw.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip().strip("-").strip().strip('"').strip("'")
            if not s or s.startswith("#") or ":" in s and not s.replace(":", "").replace(".", "").isdigit() and "/" not in s:
                # crude: skip yaml keys
                if s.endswith(":") or s in {"ip", "cidr", "whitelist", "reason", "name", "description"}:
                    continue
            try:
                if "/" in s:
                    found.add(str(ipaddress.ip_network(s, strict=False)))
                else:
                    found.add(str(ipaddress.ip_address(s)))
            except ValueError:
                continue
    items = sorted(found, key=lambda x: (":" in x, "/" in x, x))
    ALLOWLIST_PATH.write_text(
        "# Attack Inbox allowlist (global) — Fail2ban + CrowdSec\n"
        + "\n".join(items)
        + ("\n" if items else ""),
        encoding="utf-8",
    )
    cs = sync_crowdsec_allowlist(items)
    fb = sync_fail2ban_allowlist(items)
    ms = sync_modsec_allowlist(items)
    print(json.dumps({"ok": True, "seeded": len(items), "items": items, "crowdsec": cs, "fail2ban": fb, "modsecurity": ms}, indent=2))
    return 0



def audit_write(action: str, ip: str | None = None, detail: str = "", actor: str = "system") -> None:
    conn = ensure_data()
    conn.execute(
        "INSERT INTO audit (ts, actor, action, ip, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (utc_now(), actor, action, ip, detail[:1000], utc_now()),
    )
    conn.commit()
    conn.close()


def verify_ip_cmd(args: argparse.Namespace) -> int:
    ip = validate_ip(args.ip)
    fb = {"banned_in": []}
    code, out, _ = run_cmd(["fail2ban-client", "status"])
    if code == 0:
        jails = []
        for line in out.splitlines():
            if "Jail list:" in line:
                jails = [j.strip() for j in line.split(":", 1)[1].replace(",", " ").split() if j.strip()]
        for jail in jails:
            c2, o2, _ = run_cmd(["fail2ban-client", "status", jail])
            if c2 == 0 and ip in o2:
                fb["banned_in"].append(jail)
    c3, o3, e3 = run_cmd(["cscli", "decisions", "list", "-o", "json"])
    cs_hits = []
    if c3 == 0 and o3.strip():
        try:
            data = json.loads(o3)
            for d in flatten_crowdsec_decisions(data):
                if extract_crowdsec_ip(d) == ip:
                    cs_hits.append({"id": d.get("id"), "scenario": d.get("scenario"), "type": d.get("type")})
        except Exception:
            pass
    print(json.dumps({
        "ok": True,
        "ip": ip,
        "fail2ban_banned": bool(fb["banned_in"]),
        "fail2ban_jails": fb["banned_in"],
        "crowdsec_banned": bool(cs_hits),
        "crowdsec": cs_hits,
        "clear": (not fb["banned_in"] and not cs_hits),
    }, indent=2))
    return 0


def geo_lookup(ip: str) -> dict:
    cache = DATA_DIR / "geo_cache.json"
    cached = {}
    if cache.exists():
        try:
            cached = json.loads(cache.read_text(encoding="utf-8"))
        except Exception:
            cached = {}
    if ip in cached and (cached[ip].get("_ts", 0) > time.time() - 86400 * 7):
        return cached[ip]
    info = {"ip": ip, "country": None, "countryCode": None, "as": None, "org": None, "city": None, "source": None}
    # HTTPS geo (ipapi.co free tier); never use cleartext IP intel
    try:
        url = f"https://ipapi.co/{ip}/json/"
        with safe_urlopen(url, timeout=4) as resp:
            raw = resp.read(65536).decode("utf-8", errors="ignore")
            data = json.loads(raw)
        if isinstance(data, dict) and not data.get("error"):
            info.update({
                "country": data.get("country_name") or data.get("country"),
                "countryCode": data.get("country_code") or data.get("country"),
                "as": data.get("asn"),
                "org": data.get("org") or data.get("org_name"),
                "city": data.get("city"),
                "source": "ipapi.co",
            })
        elif isinstance(data, dict) and data.get("error"):
            info["error"] = str(data.get("reason") or data.get("error"))[:120]
    except Exception as exc:
        info["error"] = str(exc)[:120]
    info["_ts"] = time.time()
    cached[ip] = info
    try:
        cache.write_text(json.dumps(cached), encoding="utf-8")
        os.chmod(cache, 0o600)
    except Exception:
        pass
    return info


def geo_cmd(args: argparse.Namespace) -> int:
    ip = validate_ip(args.ip)
    print(json.dumps(geo_lookup(ip), indent=2))
    return 0


def investigate_cmd(args: argparse.Namespace) -> int:
    ip = validate_ip(args.ip)
    conn = ensure_data()
    cur = conn.execute(
        "SELECT id, ts, source, action, ip, reason, status, target, raw FROM events WHERE ip=? ORDER BY id DESC LIMIT ?",
        (ip, int(args.limit)),
    )
    events = []
    for r in cur.fetchall():
        events.append({
            "id": r[0], "ts": r[1], "source": r[2], "action": r[3], "ip": r[4],
            "reason": r[5], "status": r[6], "target": r[7] or "", "detail": summarize_raw(r[8], 300),
        })
    notes = [{"note": r[0], "created_at": r[1]} for r in conn.execute(
        "SELECT note, created_at FROM notes WHERE ip=? ORDER BY id DESC LIMIT 20", (ip,)
    ).fetchall()]
    conn.close()
    verify = None
    # inline verify without printing
    import io
    from contextlib import redirect_stdout
    class A: pass
    a = A(); a.ip = ip
    buf = io.StringIO()
    with redirect_stdout(buf):
        verify_ip_cmd(a)
    try:
        verify = json.loads(buf.getvalue())
    except Exception:
        verify = {"raw": buf.getvalue()[:200]}
    geo = geo_lookup(ip) if bool(getattr(args, "geo", False)) else None
    print(json.dumps({
        "ok": True,
        "ip": ip,
        "events": events,
        "count": len(events),
        "notes": notes,
        "verify": verify,
        "geo": geo,
    }, indent=2))
    return 0


def lockout_check_cmd(_: argparse.Namespace) -> int:
    """Warn if allowlisted/admin IPs are currently banned (fast single-pass)."""
    cache_path = DATA_DIR / "lockout_cache.json"
    # Cache ~45s to keep inbox snappy
    if cache_path.exists():
        try:
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            if time.time() - float(cached.get("_ts", 0)) < 45:
                print(json.dumps({k: v for k, v in cached.items() if k != "_ts"}, indent=2))
                return 0
        except Exception:
            pass

    items = read_allowlist_items()
    trusted_hosts = set()
    trusted_nets = []
    for it in items:
        try:
            if "/" in it:
                trusted_nets.append(ipaddress.ip_network(it, strict=False))
            else:
                trusted_hosts.add(str(ipaddress.ip_address(it)))
        except ValueError:
            continue

    banned = {}  # ip -> {fail2ban_jails:[], crowdsec:bool}

    # Fail2ban: one status per jail
    code, out, _ = run_cmd(["fail2ban-client", "status"])
    if code == 0:
        jails = []
        for line in out.splitlines():
            if "Jail list:" in line:
                jails = [j.strip() for j in line.split(":", 1)[1].replace(",", " ").split() if j.strip()]
        for jail in jails:
            c2, o2, _ = run_cmd(["fail2ban-client", "status", jail])
            if c2 != 0:
                continue
            for line in o2.splitlines():
                if "Banned IP list:" not in line:
                    continue
                for tok in line.split(":", 1)[1].split():
                    try:
                        ip = str(ipaddress.ip_address(tok))
                    except ValueError:
                        continue
                    hit = ip in trusted_hosts or any(ipaddress.ip_address(ip) in n for n in trusted_nets)
                    if hit:
                        banned.setdefault(ip, {"ip": ip, "fail2ban_jails": [], "crowdsec_banned": False, "fail2ban_banned": True, "clear": False})
                        banned[ip]["fail2ban_jails"].append(jail)

    # CrowdSec: one decisions list
    c3, o3, _ = run_cmd(["cscli", "decisions", "list", "-o", "json"])
    if c3 == 0 and o3.strip():
        try:
            data = json.loads(o3)
            for d in flatten_crowdsec_decisions(data):
                ip = extract_crowdsec_ip(d)
                if not ip:
                    continue
                hit = ip in trusted_hosts or any(ipaddress.ip_address(ip) in n for n in trusted_nets)
                if hit:
                    banned.setdefault(ip, {"ip": ip, "fail2ban_jails": [], "crowdsec_banned": True, "fail2ban_banned": False, "clear": False})
                    banned[ip]["crowdsec_banned"] = True
                    banned[ip]["clear"] = False
        except Exception:
            pass

    warnings = list(banned.values())
    result = {"ok": True, "warnings": warnings, "checked": len(trusted_hosts) + len(trusted_nets), "fast": True}
    try:
        cache_path.write_text(json.dumps({**result, "_ts": time.time()}), encoding="utf-8")
    except Exception:
        pass
    print(json.dumps(result, indent=2))
    return 0


def mute_add_cmd(args: argparse.Namespace) -> int:
    ip = validate_ip(args.ip)
    hours = max(1, min(24 * 30, int(args.hours)))
    until = datetime.now(timezone.utc).timestamp() + hours * 3600
    until_ts = datetime.fromtimestamp(until, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    reason = (args.reason or "").strip()[:300]
    conn = ensure_data()
    conn.execute("DELETE FROM mutes WHERE ip=?", (ip,))
    conn.execute(
        "INSERT INTO mutes (ip, until_ts, reason, created_at) VALUES (?, ?, ?, ?)",
        (ip, until_ts, reason, utc_now()),
    )
    conn.commit()
    conn.close()
    audit_write("mute", ip, f"hours={hours}; {reason}")
    print(json.dumps({"ok": True, "ip": ip, "until": until_ts, "hours": hours}, indent=2))
    return 0


def mute_list_cmd(_: argparse.Namespace) -> int:
    conn = ensure_data()
    # prune expired
    conn.execute("DELETE FROM mutes WHERE until_ts < ?", (utc_now(),))
    conn.commit()
    rows = [
        {"ip": r[0], "until": r[1], "reason": r[2], "created_at": r[3]}
        for r in conn.execute("SELECT ip, until_ts, reason, created_at FROM mutes ORDER BY until_ts").fetchall()
    ]
    conn.close()
    print(json.dumps({"ok": True, "items": rows}, indent=2))
    return 0


def note_add_cmd(args: argparse.Namespace) -> int:
    ip = validate_ip(args.ip)
    note = (args.note or "").strip()[:500]
    if not note:
        print(json.dumps({"ok": False, "error": "empty note"}))
        return 2
    conn = ensure_data()
    conn.execute("INSERT INTO notes (ip, note, created_at) VALUES (?, ?, ?)", (ip, note, utc_now()))
    conn.commit()
    conn.close()
    audit_write("note", ip, note)
    print(json.dumps({"ok": True, "ip": ip, "note": note}, indent=2))
    return 0


def false_positive_cmd(args: argparse.Namespace) -> int:
    ip = validate_ip(args.ip)
    note = (args.note or "Marked false positive").strip()[:500]
    class A: pass
    a = A(); a.ip = ip
    import io
    from contextlib import redirect_stdout
    buf = io.StringIO()
    with redirect_stdout(buf):
        whitelist_add_cmd(a)
    conn = ensure_data()
    conn.execute("INSERT INTO notes (ip, note, created_at) VALUES (?, ?, ?)", (ip, f"FP: {note}", utc_now()))
    conn.commit()
    conn.close()
    audit_write("false_positive", ip, note)
    print(json.dumps({"ok": True, "ip": ip, "note": note, "whitelist": True}, indent=2))
    return 0


def audit_list_cmd(args: argparse.Namespace) -> int:
    conn = ensure_data()
    rows = [
        {"id": r[0], "ts": r[1], "actor": r[2], "action": r[3], "ip": r[4], "detail": r[5]}
        for r in conn.execute(
            "SELECT id, ts, actor, action, ip, detail FROM audit ORDER BY id DESC LIMIT ?",
            (int(args.limit),),
        ).fetchall()
    ]
    conn.close()
    print(json.dumps({"ok": True, "items": rows}, indent=2))
    return 0


def domains_cmd(args: argparse.Namespace) -> int:
    conn = ensure_data()
    cur = conn.execute(
        "SELECT target, ip, reason, ts, status FROM events WHERE source='modsecurity' ORDER BY id DESC LIMIT ?",
        (int(args.limit),),
    )
    by = {}
    for target, ip, reason, ts, status in cur.fetchall():
        host = (target or "").split("/")[0].split(" ")[-1] if target else ""
        # target may be "GET host/path"
        parts = (target or "").split()
        if len(parts) >= 2 and parts[0] in {"GET", "POST", "PUT", "HEAD", "OPTIONS", "PATCH", "DELETE"}:
            hostpath = parts[1]
        else:
            hostpath = target or ""
        host = hostpath.split("/")[0] if hostpath else "(unknown)"
        by.setdefault(host, {"host": host, "count": 0, "ips": set(), "last_ts": ts, "samples": []})
        by[host]["count"] += 1
        if ip:
            by[host]["ips"].add(ip)
        if len(by[host]["samples"]) < 5:
            by[host]["samples"].append({"ts": ts, "ip": ip, "reason": reason, "status": status, "target": target})
    conn.close()
    rows = []
    for h, v in by.items():
        rows.append({
            "host": h,
            "count": v["count"],
            "unique_ips": len(v["ips"]),
            "last_ts": v["last_ts"],
            "samples": v["samples"],
        })
    rows.sort(key=lambda x: -x["count"])
    print(json.dumps({"ok": True, "domains": rows}, indent=2))
    return 0


def webhook_load() -> dict:
    path = DATA_DIR / "webhooks.json"
    if not path.exists():
        return {"enabled": False, "url": "", "events": ["ban", "critical", "unban", "allowlist", "watch"]}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {"enabled": False, "url": "", "events": ["ban", "critical", "unban", "allowlist", "watch"]}


def webhook_save_cmd(args: argparse.Namespace) -> int:
    cfg = webhook_load()
    if args.url is not None:
        cfg["url"] = (args.url or "").strip()
    if args.enabled is not None:
        cfg["enabled"] = bool(args.enabled)
    ch = getattr(args, "channel", None)
    if ch is not None and str(ch).strip():
        cfg["channel"] = str(ch).strip().lower()
    if getattr(args, "token", None) is not None:
        cfg["token"] = str(args.token or "").strip()
    if getattr(args, "chat_id", None) is not None:
        cfg["chat_id"] = str(args.chat_id or "").strip()
    if getattr(args, "dedupe_seconds", None) is not None:
        try:
            cfg["dedupe_seconds"] = max(60, min(86400, int(args.dedupe_seconds)))
        except Exception:
            pass
    _save_json("webhooks.json", cfg)
    audit_write("webhook_config", None, json.dumps({k: cfg.get(k) for k in cfg if k != "token"})[:300])
    safe = {**cfg, "url": cfg.get("url", "")}
    if "token" in safe:
        safe["token"] = "***" if safe["token"] else ""
    print(json.dumps({"ok": True, "config": safe}, indent=2))
    return 0


def webhook_test_cmd(_: argparse.Namespace) -> int:
    cfg = webhook_load()
    if not cfg.get("enabled") or not cfg.get("url"):
        print(json.dumps({"ok": False, "error": "webhook not configured"}))
        return 2
    payload = {"product": "Attack Inbox", "event": "test", "ts": utc_now()}
    try:
        with safe_urlopen(
            str(cfg.get("url") or ""),
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": "AttackInbox/MK"},
            timeout=5,
            method="POST",
        ) as resp:
            code = resp.getcode()
        print(json.dumps({"ok": True, "status": code}))
        return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)[:200]}))
        return 1


def policy_packs_cmd(_: argparse.Namespace) -> int:
    print(json.dumps({"ok": True, "packs": policy_packs_data()}, indent=2))
    return 0



def _events_for_ip(ip: str, limit: int = 50) -> list:
    conn = ensure_data()
    cur = conn.execute(
        "SELECT id, ts, source, action, ip, reason, status, target, raw FROM events WHERE ip=? ORDER BY id DESC LIMIT ?",
        (ip, limit),
    )
    rows = []
    for r in cur.fetchall():
        rows.append({
            "id": r[0], "ts": r[1], "source": r[2], "action": r[3], "ip": r[4],
            "reason": r[5], "status": r[6], "target": r[7] or "", "raw": (r[8] or "")[:400],
        })
    conn.close()
    return rows


def triage_event(e: dict) -> dict:
    """Heuristic triage: critical / noise / likely_fp."""
    source = (e.get("source") or "").lower()
    reason = (e.get("reason") or "").lower()
    target = (e.get("target") or "").lower()
    label = "noise"
    score = 20
    why = "Low-signal or generic probe"
    if source == "modsecurity":
        if any(x in reason for x in ("xss", "rfi", "lfi", "sql", "rce", "path recursion", ".env")):
            label, score, why = "critical", 90, "WAF blocked a high-risk web payload"
        elif "webfinger" in target or "well-known" in target:
            label, score, why = "likely_fp", 45, "Common federation/crawler path; often false positive"
        else:
            label, score, why = "noise", 40, "ModSecurity deny without critical keywords"
    elif source == "crowdsec":
        if "ssh-bf" in reason or "ssh" in reason:
            label, score, why = "critical", 85, "SSH brute force scenario"
        elif "http" in reason:
            label, score, why = "noise", 55, "HTTP probing / crawl scenario"
        else:
            label, score, why = "noise", 50, "CrowdSec decision"
    elif source == "fail2ban":
        if "ssh" in reason or "recidive" in reason:
            label, score, why = "critical", 80, "Fail2ban jail indicates repeated abuse"
        else:
            label, score, why = "noise", 50, "Fail2ban jail ban"
    return {"label": label, "score": score, "why": why}


def explain_cmd(args: argparse.Namespace) -> int:
    ip = validate_ip(args.ip)
    events = _events_for_ip(ip, 30)
    if not events:
        print(json.dumps({
            "ok": True, "ip": ip,
            "summary": f"No stored events for {ip} in Attack Inbox history.",
            "plain": f"{ip}: no recent Attack Inbox events.",
            "triage": None, "events": [],
        }, indent=2))
        return 0
    latest = events[0]
    tri = triage_event(latest)
    parts = [
        f"IP {ip} was flagged by {latest.get('source')} ({latest.get('action')}).",
        f"Reason: {latest.get('reason') or 'n/a'}.",
    ]
    if latest.get("target"):
        parts.append(f"Target: {latest['target']}.")
    parts.append(f"Triage: {tri['label']} — {tri['why']}.")
    if len(events) > 1:
        parts.append(f"Seen in {len(events)} stored events across sources.")
    sources = sorted({(e.get('source') or '') for e in events})
    plain = " ".join(parts)
    print(json.dumps({
        "ok": True, "ip": ip, "summary": plain, "plain": plain,
        "triage": tri, "sources": sources, "latest": latest, "count": len(events),
    }, indent=2))
    return 0


def preview_cmd(args: argparse.Namespace) -> int:
    ip = validate_ip(args.ip)
    import io
    from contextlib import redirect_stdout
    class A: pass
    a = A(); a.ip = ip
    buf = io.StringIO()
    with redirect_stdout(buf):
        verify_ip_cmd(a)
    try:
        verify = json.loads(buf.getvalue())
    except Exception:
        verify = {}
    events = _events_for_ip(ip, 20)
    allow = read_allowlist_items()
    already = ip in allow or any(
        ("/" in x and ip_in_cidr(ip, x)) for x in allow
    )
    impact = {
        "unban_would_clear_fail2ban_jails": verify.get("fail2ban_jails") or [],
        "unban_would_clear_crowdsec": bool(verify.get("crowdsec_banned")),
        "allow_would_add_global_allowlist": not already,
        "already_allowlisted": already,
        "active_events": sum(1 for e in events if (e.get("status") or "") == "active"),
        "sources_touched": sorted({e.get("source") for e in events if e.get("source")}),
    }
    print(json.dumps({"ok": True, "ip": ip, "verify": verify, "impact": impact, "events_sample": events[:5]}, indent=2))
    return 0


def forensic_pack_cmd(args: argparse.Namespace) -> int:
    ip = validate_ip(args.ip)
    import io
    from contextlib import redirect_stdout
    class A: pass
    a = A(); a.ip = ip
    buf = io.StringIO()
    with redirect_stdout(buf):
        explain_cmd(a)
    try:
        exp = json.loads(buf.getvalue())
    except Exception:
        exp = {}
    geo = geo_lookup(ip)
    events = _events_for_ip(ip, 5)
    lines = [
        "Attack Inbox forensic pack (MK)",
        f"IP: {ip}",
        f"Country: {geo.get('country') or '—'} ({geo.get('countryCode') or '—'})",
        f"ASN/Org: {geo.get('as') or ''} {geo.get('org') or ''}".strip(),
        f"Summary: {exp.get('plain') or 'n/a'}",
        "Last events:",
    ]
    for e in events:
        lines.append(f"- {e.get('ts')} | {e.get('source')} | {e.get('reason')} | {e.get('target')}")
    text = "\n".join(lines)
    print(json.dumps({"ok": True, "ip": ip, "text": text, "geo": geo, "explain": exp}, indent=2))
    return 0


def storyline_cmd(args: argparse.Namespace) -> int:
    ip = validate_ip(args.ip)
    events = list(reversed(_events_for_ip(ip, int(args.limit))))
    timeline = []
    for e in events:
        tri = triage_event(e)
        timeline.append({
            "ts": e.get("ts"),
            "source": e.get("source"),
            "action": e.get("action"),
            "reason": e.get("reason"),
            "target": e.get("target"),
            "status": e.get("status"),
            "triage": tri["label"],
        })
    print(json.dumps({"ok": True, "ip": ip, "timeline": timeline, "count": len(timeline)}, indent=2))
    return 0


def triage_list_cmd(args: argparse.Namespace) -> int:
    conn = ensure_data()
    cur = conn.execute(
        "SELECT id, ts, source, action, ip, reason, status, target FROM events ORDER BY id DESC LIMIT ?",
        (int(args.limit),),
    )
    rows = []
    counts = {"critical": 0, "noise": 0, "likely_fp": 0}
    for r in cur.fetchall():
        e = {"id": r[0], "ts": r[1], "source": r[2], "action": r[3], "ip": r[4], "reason": r[5], "status": r[6], "target": r[7] or ""}
        tri = triage_event(e)
        e["triage"] = tri
        counts[tri["label"]] = counts.get(tri["label"], 0) + 1
        rows.append(e)
    conn.close()
    print(json.dumps({"ok": True, "counts": counts, "events": rows}, indent=2))
    return 0


def _json_file(name: str, default):
    path = DATA_DIR / name
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _save_json(name: str, data) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    path = DATA_DIR / name
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    if name in ("fleet.json", "webhooks.json", "digests.json"):
        try:
            path.chmod(0o600)
        except Exception:
            pass


def safe_browse_cmd(args: argparse.Namespace) -> int:
    domain = (args.domain or "").strip().lower().lstrip(".")
    minutes = max(5, min(120, int(args.minutes)))
    if not domain or "/" in domain or " " in domain:
        print(json.dumps({"ok": False, "error": "invalid domain"}))
        return 2
    until = datetime.now(timezone.utc).timestamp() + minutes * 60
    until_ts = datetime.fromtimestamp(until, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    items = _json_file("safe_browse.json", [])
    if not isinstance(items, list):
        items = []
    items = [x for x in items if isinstance(x, dict) and (x.get("until") or "") > utc_now()]
    items.append({"domain": domain, "until": until_ts, "created_at": utc_now()})
    _save_json("safe_browse.json", items)
    audit_write("safe_browse", None, f"{domain} until {until_ts}")
    print(json.dumps({
        "ok": True, "domain": domain, "until": until_ts, "minutes": minutes,
        "note": "Inbox will quiet ModSec rows for this host until expiry (not a WAF bypass).",
    }, indent=2))
    return 0


def safe_browse_list_cmd(_: argparse.Namespace) -> int:
    items = _json_file("safe_browse.json", [])
    if not isinstance(items, list):
        items = []
    active = [x for x in items if isinstance(x, dict) and (x.get("until") or "") > utc_now()]
    _save_json("safe_browse.json", active)
    print(json.dumps({"ok": True, "items": active}, indent=2))
    return 0


def watch_add_cmd(args: argparse.Namespace) -> int:
    ip = validate_ip(args.ip)
    items = _json_file("watched.json", [])
    if not isinstance(items, list):
        items = []
    if not any(x.get("ip") == ip for x in items if isinstance(x, dict)):
        items.append({"ip": ip, "note": (args.note or "").strip()[:200], "created_at": utc_now()})
        _save_json("watched.json", items)
        audit_write("watch_add", ip, args.note or "")
    print(json.dumps({"ok": True, "items": items}, indent=2))
    return 0


def watch_list_cmd(_: argparse.Namespace) -> int:
    items = _json_file("watched.json", [])
    # annotate if seen recently active
    conn = ensure_data()
    out = []
    for w in (items if isinstance(items, list) else []):
        ip = w.get("ip")
        cur = conn.execute(
            "SELECT COUNT(*), MAX(ts) FROM events WHERE ip=? AND status='active'", (ip,)
        ).fetchone()
        out.append({**w, "active_count": cur[0] or 0, "last_ts": cur[1]})
    conn.close()
    print(json.dumps({"ok": True, "items": out}, indent=2))
    return 0


def watch_remove_cmd(args: argparse.Namespace) -> int:
    ip = validate_ip(args.ip)
    items = _json_file("watched.json", [])
    items = [x for x in (items if isinstance(items, list) else []) if x.get("ip") != ip]
    _save_json("watched.json", items)
    audit_write("watch_remove", ip, "")
    print(json.dumps({"ok": True, "items": items}, indent=2))
    return 0


def quiet_hours_cmd(args: argparse.Namespace) -> int:
    cfg = _json_file("quiet_hours.json", {"enabled": False, "start": "22:00", "end": "07:00", "allow_critical": True})
    if args.enabled is not None:
        cfg["enabled"] = bool(args.enabled)
    if args.start:
        cfg["start"] = args.start
    if args.end:
        cfg["end"] = args.end
    if args.allow_critical is not None:
        cfg["allow_critical"] = bool(args.allow_critical)
    _save_json("quiet_hours.json", cfg)
    print(json.dumps({"ok": True, "config": cfg}, indent=2))
    return 0



def lookup_abuse_contacts(ip: str) -> dict:
    """Find ISP abuse-team emails via RIPE Stat, fallback RDAP. Cached."""
    cache_path = DATA_DIR / "abuse_cache.json"
    try:
        cache = json.loads(cache_path.read_text(encoding="utf-8")) if cache_path.exists() else {}
    except Exception:
        cache = {}
    if not isinstance(cache, dict):
        cache = {}
    hit = cache.get(ip)
    if isinstance(hit, dict) and hit.get("emails") is not None and hit.get("ts"):
        try:
            age = time.time() - datetime.strptime(hit["ts"].replace("Z", "+0000"), "%Y-%m-%dT%H:%M:%S%z").timestamp()
            if age < 7 * 86400:
                return hit
        except Exception:
            pass

    emails: list[str] = []
    org = ""
    rir = ""
    source = ""

    # 1) RIPE Stat abuse-contact-finder (works globally via bootstrap)
    try:
        import urllib.request
        url = f"https://stat.ripe.net/data/abuse-contact-finder/data.json?resource={ip}"
        req = urllib.request.Request(url, headers={"User-Agent": "AttackInbox/MK", "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        d = data.get("data") if isinstance(data, dict) else {}
        if isinstance(d, dict):
            for e in d.get("abuse_contacts") or []:
                e = str(e).strip().lower()
                if "@" in e and e not in emails:
                    emails.append(e)
            rir = str(d.get("authoritative_rir") or "")
            if emails:
                source = "ripe_stat"
    except Exception:
        pass

    # 2) RDAP fallback — parse entity vcards / roles
    if not emails:
        try:
            import urllib.request
            url = f"https://rdap.org/ip/{ip}"
            req = urllib.request.Request(url, headers={"User-Agent": "AttackInbox/MK", "Accept": "application/rdap+json, application/json"})
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            org = str(data.get("name") or data.get("handle") or "")
            def walk(entities):
                for ent in entities or []:
                    if not isinstance(ent, dict):
                        continue
                    roles = [str(r).lower() for r in (ent.get("roles") or [])]
                    vcard = ent.get("vcardArray")
                    ent_emails = []
                    if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                        for item in vcard[1]:
                            if isinstance(item, list) and len(item) >= 4 and item[0] == "email":
                                em = str(item[3]).strip().lower()
                                if "@" in em:
                                    ent_emails.append(em)
                            if isinstance(item, list) and len(item) >= 4 and item[0] == "fn" and not org:
                                pass
                    prefer = "abuse" in roles or any(
                        isinstance(item, list) and len(item) >= 2 and isinstance(item[1], dict) and item[1].get("type") == "abuse"
                        for item in (vcard[1] if isinstance(vcard, list) and len(vcard) >= 2 else [])
                    )
                    for em in ent_emails:
                        if prefer or "abuse" in em:
                            if em not in emails:
                                emails.append(em)
                    # recurse
                    walk(ent.get("entities"))
            walk(data.get("entities"))
            # if still empty, take any emails found on entities
            if not emails:
                def all_emails(entities, acc):
                    for ent in entities or []:
                        if not isinstance(ent, dict):
                            continue
                        vcard = ent.get("vcardArray")
                        if isinstance(vcard, list) and len(vcard) >= 2:
                            for item in vcard[1]:
                                if isinstance(item, list) and len(item) >= 4 and item[0] == "email":
                                    em = str(item[3]).strip().lower()
                                    if "@" in em and em not in acc:
                                        acc.append(em)
                        all_emails(ent.get("entities"), acc)
                all_emails(data.get("entities"), emails)
            if emails:
                source = "rdap"
        except Exception:
            pass

    # Prefer abuse@ addresses first
    emails.sort(key=lambda e: (0 if e.startswith("abuse@") or "abuse" in e.split("@")[0] else 1, e))
    result = {
        "emails": emails[:5],
        "primary": emails[0] if emails else "",
        "org": org,
        "rir": rir,
        "source": source or ("none" if not emails else source),
        "ts": utc_now(),
    }
    cache[ip] = result
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        # keep cache bounded
        if len(cache) > 2000:
            for k in list(cache.keys())[:500]:
                cache.pop(k, None)
        cache_path.write_text(json.dumps(cache, indent=2), encoding="utf-8")
    except Exception:
        pass
    return result


def abuse_report_cmd(args: argparse.Namespace) -> int:
    ip = validate_ip(args.ip)
    geo = geo_lookup(ip)
    abuse = lookup_abuse_contacts(ip)
    events = _events_for_ip(ip, 40)

    # Live engine status
    import io
    from contextlib import redirect_stdout
    class A:
        pass
    a = A()
    a.ip = ip
    buf = io.StringIO()
    with redirect_stdout(buf):
        try:
            verify_ip_cmd(a)
        except Exception:
            pass
    try:
        verify = json.loads(buf.getvalue() or "{}")
    except Exception:
        verify = {}

    # Aggregate evidence
    by_source: dict = {}
    by_status: dict = {}
    targets = []
    reasons = []
    triage_worst = None
    first_ts = None
    last_ts = None
    for e in events:
        src = e.get("source") or "unknown"
        st = e.get("status") or "unknown"
        by_source[src] = by_source.get(src, 0) + 1
        by_status[st] = by_status.get(st, 0) + 1
        ts = e.get("ts") or ""
        if ts and (first_ts is None or ts < first_ts):
            first_ts = ts
        if ts and (last_ts is None or ts > last_ts):
            last_ts = ts
        tgt = (e.get("target") or "").strip()
        if tgt and tgt not in targets and tgt.lower() not in {src.lower(), "crowdsec", "cscli", "capi"}:
            targets.append(tgt)
        reason = (e.get("reason") or "").strip()
        if reason and reason not in reasons:
            reasons.append(reason)
        try:
            tri = triage_event(e)
        except Exception:
            tri = {"label": "noise", "score": 0, "why": ""}
        if triage_worst is None or int(tri.get("score") or 0) > int(triage_worst.get("score") or 0):
            triage_worst = {**tri, "sample_ts": ts, "sample_source": src, "sample_reason": reason}

    primary = abuse.get("primary") or ""
    emails = abuse.get("emails") or ([] if not primary else [primary])
    try:
        reporter_host = socket.gethostname()
    except Exception:
        reporter_host = "plesk-host"

    subject = f"Abuse report: {ip} — {by_source.get('fail2ban', 0)} F2B / {by_source.get('crowdsec', 0)} CS / {by_source.get('modsecurity', 0)} ModSec hits"

    greeting = "Dear Abuse Team,"
    if primary:
        greeting = f"Dear Abuse Team ({primary}),"

    f2b_jails = verify.get("fail2ban_jails") or []
    if isinstance(f2b_jails, str):
        f2b_jails = [f2b_jails]
    cs_banned = bool(verify.get("crowdsec_banned"))
    f2b_banned = bool(verify.get("fail2ban_banned") or f2b_jails)

    lines = [
        greeting,
        "",
        "This is an automated abuse report from Attack Inbox (MK) on a production Plesk host.",
        "Please investigate the network below and take appropriate action (null-route, suspend, or warn the customer).",
        "",
        "=== 1. Subject IP ===",
        f"IP:              {ip}",
        f"First seen:      {first_ts or 'n/a'}",
        f"Last seen:       {last_ts or 'n/a'}",
        f"Total events:    {len(events)} (stored window)",
        f"By source:       {', '.join(f'{k}={v}' for k, v in sorted(by_source.items())) or 'n/a'}",
        f"By status:       {', '.join(f'{k}={v}' for k, v in sorted(by_status.items())) or 'n/a'}",
        "",
        "=== 2. Network / ISP ===",
        f"Country:         {geo.get('country') or 'n/a'} ({geo.get('countryCode') or ''})",
        f"City / Region:   {geo.get('city') or 'n/a'} / {geo.get('regionName') or geo.get('region') or 'n/a'}",
        f"ASN / Org:       {geo.get('as') or 'n/a'} — {geo.get('org') or 'n/a'}",
        f"ISP / Network:   {abuse.get('org') or geo.get('isp') or geo.get('org') or 'n/a'}",
        f"RIR:             {abuse.get('rir') or 'n/a'}",
        f"Abuse mailbox:   {', '.join(emails) if emails else 'not auto-detected'}",
        f"Lookup source:   {abuse.get('source') or 'n/a'}",
        "",
        "=== 3. Current enforcement on reporter host ===",
        f"Fail2ban banned: {'YES — jails: ' + ', '.join(map(str, f2b_jails)) if f2b_banned else 'no / clear'}",
        f"CrowdSec banned: {'YES' if cs_banned else 'no / clear'}",
        "",
        "=== 4. Risk triage ===",
    ]
    if triage_worst:
        lines += [
            f"Highest triage:  {triage_worst.get('label')} (score {triage_worst.get('score')})",
            f"Why:             {triage_worst.get('why')}",
            f"Sample:          {triage_worst.get('sample_ts')} {triage_worst.get('sample_source')} — {triage_worst.get('sample_reason')}",
        ]
    else:
        lines.append("Highest triage:  n/a")

    lines += ["", "=== 5. Hosts / targets observed ==="]
    if targets:
        for t in targets[:20]:
            lines.append(f"- {t}")
    else:
        lines.append("- (no distinct HTTP hosts recorded; see engine reasons below)")

    lines += ["", "=== 6. Distinct reasons / scenarios ==="]
    for r in reasons[:20]:
        lines.append(f"- {r}")
    if not reasons:
        lines.append("- n/a")

    lines += ["", "=== 7. Chronological evidence (newest first) ==="]
    for e in events[:25]:
        try:
            tri = triage_event(e)
            tlab = tri.get("label") or ""
        except Exception:
            tlab = ""
        raw = (e.get("raw") or "").strip()
        # Prefer a short ModSec/match snippet
        snippet = ""
        if raw:
            for line in raw.splitlines():
                s = line.strip()
                if not s:
                    continue
                low = s.lower()
                if low.startswith("message:") or "id " in low or "matched" in low or s.startswith("["):
                    snippet = s[:220]
                    break
            if not snippet:
                snippet = " ".join(raw.split())[:180]
        bit = (
            f"- [{e.get('ts')}] {e.get('source')}/{e.get('action')} "
            f"status={e.get('status')} triage={tlab}"
        )
        if e.get("reason"):
            bit += f" | reason={e.get('reason')}"
        if e.get("target"):
            bit += f" | target={e.get('target')}"
        lines.append(bit)
        if snippet:
            lines.append(f"    evidence: {snippet}")

    lines += [
        "",
        "=== 8. Reporter ===",
        f"Product:         Attack Inbox by MK",
        f"Host:            {reporter_host}",
        f"Generated (UTC): {utc_now()}",
        "",
        "Please confirm receipt and advise of action taken against the customer or network segment.",
        "If this mailbox is incorrect, kindly forward to your abuse desk.",
        "",
    ]

    text = "\n".join(lines)

    # Mailto bodies have client length limits — keep a strong but capped variant
    mailto_text = text
    if len(mailto_text) > 3500:
        # keep headers + first evidence block truncated
        cut = mailto_text[:3200]
        mailto_text = cut + "\n\n[Evidence truncated for mailto length — full report is available in Attack Inbox Investigate UI]\n"

    from urllib.parse import quote
    if primary:
        mailto = "mailto:" + quote(primary, safe="@.+_-") + "?subject=" + quote(subject) + "&body=" + quote(mailto_text)
    else:
        mailto = "mailto:?subject=" + quote(subject) + "&body=" + quote(mailto_text)
    if len(emails) > 1:
        mailto += "&cc=" + quote(",".join(emails[1:3]))

    print(json.dumps({
        "ok": True,
        "ip": ip,
        "subject": subject,
        "body": text,
        "mailto_hint": mailto,
        "abuse_emails": emails,
        "abuse_primary": primary,
        "abuse_org": abuse.get("org") or "",
        "abuse_rir": abuse.get("rir") or "",
        "abuse_source": abuse.get("source") or "",
        "evidence": {
            "event_count": len(events),
            "by_source": by_source,
            "by_status": by_status,
            "targets": targets[:20],
            "first_ts": first_ts,
            "last_ts": last_ts,
            "verify": {
                "fail2ban_banned": f2b_banned,
                "fail2ban_jails": f2b_jails,
                "crowdsec_banned": cs_banned,
            },
            "triage_worst": triage_worst,
        },
    }, indent=2))
    return 0

def baselines_cmd(_: argparse.Namespace) -> int:
    conn = ensure_data()
    now = datetime.now(timezone.utc)
    day_ago = (now.timestamp() - 86400)
    week_ago = (now.timestamp() - 86400 * 7)
    rows = conn.execute("SELECT ts, source FROM events").fetchall()
    conn.close()
    last24 = {"total": 0}
    prev = {"total": 0}
    for ts, source in rows:
        try:
            t = datetime.strptime(ts.replace("Z", "+0000"), "%Y-%m-%dT%H:%M:%S%z").timestamp()
        except Exception:
            continue
        src = source or "unknown"
        if t >= day_ago:
            last24["total"] += 1
            last24[src] = last24.get(src, 0) + 1
        elif t >= week_ago:
            prev["total"] += 1
            prev[src] = prev.get(src, 0) + 1
    # previous 6 days average per day approx
    avg_day = {k: (v / 6.0) for k, v in prev.items()}
    spikes = []
    for k, v in last24.items():
        base = avg_day.get(k, 0)
        if base > 0 and v >= base * 3:
            spikes.append({"key": k, "last24": v, "avg_prev_day": round(base, 1), "factor": round(v / base, 1)})
        elif base == 0 and v >= 20 and k != "total":
            spikes.append({"key": k, "last24": v, "avg_prev_day": 0, "factor": None})
    print(json.dumps({"ok": True, "last24h": last24, "prev6d_totals": prev, "avg_prev_day": {k: round(v, 1) for k, v in avg_day.items()}, "spikes": spikes}, indent=2))
    return 0


def playbooks_cmd(_: argparse.Namespace) -> int:
    print(json.dumps({"ok": True, "playbooks": playbooks_data()}, indent=2))
    return 0


def sla_cmd(_: argparse.Namespace) -> int:
    conn = ensure_data()
    # approximate: for each unban/false_positive/whitelist audit, find earliest active event ts for IP
    audits = conn.execute(
        "SELECT ts, action, ip FROM audit WHERE action IN ('unban','false_positive') AND ip IS NOT NULL ORDER BY id DESC LIMIT 200"
    ).fetchall()
    samples = []
    for ts, action, ip in audits:
        first = conn.execute(
            "SELECT MIN(ts) FROM events WHERE ip=?", (ip,)
        ).fetchone()[0]
        if not first:
            continue
        try:
            t0 = datetime.strptime(first.replace("Z", "+0000"), "%Y-%m-%dT%H:%M:%S%z")
            t1 = datetime.strptime(ts.replace("Z", "+0000"), "%Y-%m-%dT%H:%M:%S%z")
            mins = max(0, int((t1 - t0).total_seconds() // 60))
            samples.append({"ip": ip, "action": action, "first_event": first, "handled_at": ts, "minutes": mins})
        except Exception:
            continue
    conn.close()
    avg = int(sum(s["minutes"] for s in samples) / len(samples)) if samples else None
    print(json.dumps({"ok": True, "samples": samples[:50], "avg_minutes": avg, "count": len(samples)}, indent=2))
    return 0


def whitelist_add_cmd_with_expiry_patch_note():
    pass


def rollback_add_on_whitelist(ip: str, days: int = 7) -> None:
    items = _json_file("allowlist_expiry.json", [])
    if not isinstance(items, list):
        items = []
    until = datetime.now(timezone.utc).timestamp() + days * 86400
    until_ts = datetime.fromtimestamp(until, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    items = [x for x in items if isinstance(x, dict) and x.get("ip") != ip]
    items.append({"ip": ip, "until": until_ts, "created_at": utc_now()})
    _save_json("allowlist_expiry.json", items)


def rollback_list_cmd(_: argparse.Namespace) -> int:
    items = _json_file("allowlist_expiry.json", [])
    print(json.dumps({"ok": True, "items": items if isinstance(items, list) else []}, indent=2))
    return 0


def rollback_run_cmd(_: argparse.Namespace) -> int:
    items = _json_file("allowlist_expiry.json", [])
    if not isinstance(items, list):
        items = []
    keep = []
    removed = []
    allow = read_allowlist_items()
    for x in items:
        until = x.get("until") or ""
        ip = x.get("ip")
        if until and until > utc_now():
            keep.append(x)
            continue
        if ip and ip in allow:
            allow = [a for a in allow if a != ip]
            removed.append(ip)
            audit_write("allowlist_rollback", ip, f"expired {until}")
        # else drop expired entry
    ALLOWLIST_PATH.write_text(
        "# Attack Inbox allowlist (global) — Fail2ban + CrowdSec\n" + "\n".join(allow) + ("\n" if allow else ""),
        encoding="utf-8",
    )
    if removed:
        sync_crowdsec_allowlist(allow)
        sync_fail2ban_allowlist(allow)
        sync_modsec_allowlist(allow)
    _save_json("allowlist_expiry.json", keep)
    print(json.dumps({"ok": True, "removed": removed, "remaining": keep}, indent=2))
    return 0



# === Attack Inbox 0.4.1 ops: ModSec sync, webhooks, digests(email), cron, packs ===

MODSEC_ALLOWLIST_PATH = Path("/etc/httpd/conf/modsecurity.d/rules/tortix/99_attack_inbox_allowlist.conf")


def sync_modsec_allowlist(items: list) -> dict:
    """Write ModSecurity IP allowlist (ctl:ruleEngine=Off) into Tortix include tree."""
    ips = []
    for it in items or []:
        s = str(it).strip()
        if not s or s.startswith("#"):
            continue
        try:
            if "/" in s:
                ips.append(str(ipaddress.ip_network(s, strict=False)))
            else:
                ips.append(str(ipaddress.ip_address(s)))
        except ValueError:
            continue
    # always keep loopback
    for lb in ("127.0.0.1", "::1", "127.0.0.0/8"):
        if lb not in ips:
            ips.append(lb)
    # de-dupe preserve order
    seen = set()
    ordered = []
    for x in ips:
        if x in seen:
            continue
        seen.add(x)
        ordered.append(x)
    match = ",".join(ordered) if ordered else "127.0.0.1,::1"
    body = (
        "# Managed by Attack Inbox — do not edit by hand\n"
        f'SecRule REMOTE_ADDR "@ipMatch {match}" \\\n'
        '    "id:8900101,phase:1,nolog,pass,ctl:ruleEngine=Off,'
        'msg:\'Attack Inbox allowlist\'"\n'
    )
    try:
        MODSEC_ALLOWLIST_PATH.parent.mkdir(parents=True, exist_ok=True)
        MODSEC_ALLOWLIST_PATH.write_text(body, encoding="utf-8")
    except Exception as exc:
        return {"ok": False, "path": str(MODSEC_ALLOWLIST_PATH), "error": str(exc)[:200]}
    # graceful reload apache/httpd
    code, out, err = run_cmd(["apachectl", "graceful"])
    if code != 0:
        code, out, err = run_cmd(["systemctl", "reload", "httpd"])
    if code != 0:
        code, out, err = run_cmd(["systemctl", "reload", "apache2"])
    return {
        "ok": code == 0,
        "path": str(MODSEC_ALLOWLIST_PATH),
        "count": len(ordered),
        "reload": code,
        "detail": (out or err)[:200],
    }


def webhook_fire(event: str, payload: dict) -> dict:
    cfg = webhook_load()
    if not cfg.get("enabled") or not cfg.get("url"):
        return {"ok": False, "skipped": True, "reason": "disabled"}
    wanted = cfg.get("events") or ["ban", "critical", "unban", "allowlist"]
    if event not in wanted and "all" not in wanted:
        return {"ok": False, "skipped": True, "reason": "filtered"}
    # rate-limit / dedupe
    dedupe_s = int(cfg.get("dedupe_seconds") or 300)
    ip = ""
    try:
        ip = str((payload.get("event_row") or {}).get("ip") or payload.get("ip") or "")
    except Exception:
        ip = ""
    dedupe_key = f"{event}:{ip}"
    dedupe = _json_file("webhook_dedupe.json", {})
    if not isinstance(dedupe, dict):
        dedupe = {}
    last = float(dedupe.get(dedupe_key) or 0)
    if last and (time.time() - last) < dedupe_s:
        return {"ok": False, "skipped": True, "reason": "deduped", "event": event}
    channel = (cfg.get("channel") or "generic").lower()
    url = str(cfg.get("url") or "")
    # Telegram convenience: build API URL from token+chat_id if needed
    if channel == "telegram" and cfg.get("token") and cfg.get("chat_id") and "api.telegram.org" not in url:
        url = f"https://api.telegram.org/bot{cfg['token']}/sendMessage"
    body = {"product": "Attack Inbox", "vendor": "MK", "event": event, "ts": utc_now(), **payload}
    try:
        if channel == "telegram":
            text = f"Attack Inbox [{event}] {ip or ''} {utc_now()}"
            data = json.dumps({"chat_id": cfg.get("chat_id"), "text": text[:3500]}).encode("utf-8")
        elif channel in {"slack", "discord"}:
            data = json.dumps({"text": f"Attack Inbox `{event}` ip={ip} ts={utc_now()}"}).encode("utf-8")
        elif channel == "teams":
            data = json.dumps({"text": f"Attack Inbox [{event}] ip={ip} ts={utc_now()}"}).encode("utf-8")
        elif channel == "pagerduty":
            data = json.dumps({
                "routing_key": cfg.get("token") or "",
                "event_action": "trigger",
                "payload": {"summary": f"Attack Inbox {event} {ip}", "severity": "critical" if event == "critical" else "warning", "source": "attack-inbox"},
            }).encode("utf-8")
        else:
            data = json.dumps(body).encode("utf-8")
        with safe_urlopen(
            url,
            data=data,
            headers={"Content-Type": "application/json", "User-Agent": "AttackInbox/MK"},
            timeout=5,
            method="POST",
        ) as resp:
            dedupe[dedupe_key] = time.time()
            # prune
            cut = time.time() - 86400
            dedupe = {k: v for k, v in dedupe.items() if float(v) >= cut}
            _save_json("webhook_dedupe.json", dedupe)
            return {"ok": True, "status": resp.getcode(), "event": event, "channel": channel}
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:200], "event": event}


def _in_quiet_hours() -> bool:
    cfg = _json_file("quiet_hours.json", {"enabled": False})
    if not isinstance(cfg, dict) or not cfg.get("enabled"):
        return False
    start = str(cfg.get("start") or "22:00")
    end = str(cfg.get("end") or "07:00")
    try:
        now = datetime.now().strftime("%H:%M")
        if start <= end:
            return start <= now < end
        # overnight window
        return now >= start or now < end
    except Exception:
        return False


def digest_load() -> dict:
    return _json_file("digests.json", {
        "email_enabled": False,
        "email_to": "",
        "schedule": "daily",
        "last_sent": None,
    })


def digest_save(cfg: dict) -> None:
    _save_json("digests.json", cfg)


def digest_is_due(cfg: dict, force: bool = False) -> bool:
    if force:
        return True
    if not cfg.get("email_enabled") or not str(cfg.get("email_to") or "").strip():
        return False
    last = cfg.get("last_sent")
    if not last:
        return True
    try:
        t0 = datetime.strptime(str(last).replace("Z", "+0000"), "%Y-%m-%dT%H:%M:%S%z").timestamp()
    except Exception:
        return True
    age = time.time() - t0
    sched = str(cfg.get("schedule") or "daily")
    if sched == "hourly":
        return age >= 3600
    if sched == "weekly":
        return age >= 7 * 86400
    return age >= 86400


def digest_build_body() -> tuple[str, str]:
    conn = ensure_data()
    cur = conn.execute(
        "SELECT ts, source, action, ip, reason, status FROM events ORDER BY id DESC LIMIT 40"
    )
    rows = cur.fetchall()
    active = conn.execute("SELECT COUNT(*) FROM events WHERE status='active'").fetchone()[0]
    conn.close()
    lines = [
        "Attack Inbox digest",
        f"Generated: {utc_now()}",
        f"Active events: {active}",
        "",
        "Recent:",
    ]
    for ts, source, action, ip, reason, status in rows:
        lines.append(f"- [{status}] {ts} {source}/{action} {ip or '-'} — {(reason or '')[:120]}")
    subject = f"[Attack Inbox] {active} active · {utc_now()[:10]}"
    return subject, "\n".join(lines) + "\n"


def digest_send_email(to_addr: str, subject: str, body: str) -> dict:
    to_addr = (to_addr or "").strip()
    if not to_addr or "@" not in to_addr:
        return {"ok": False, "error": "invalid email_to"}
    msg = f"From: attack-inbox@localhost\nTo: {to_addr}\nSubject: {subject}\nContent-Type: text/plain; charset=utf-8\n\n{body}"
    try:
        p = subprocess.run(
            ["/usr/sbin/sendmail", "-t", "-oi"],
            input=msg,
            capture_output=True,
            text=True,
            timeout=20,
        )
        if p.returncode == 0:
            return {"ok": True, "via": "sendmail", "to": to_addr}
        # fallback mailx
        p2 = subprocess.run(
            ["mail", "-s", subject, to_addr],
            input=body,
            capture_output=True,
            text=True,
            timeout=20,
        )
        return {"ok": p2.returncode == 0, "via": "mail", "to": to_addr, "detail": (p2.stderr or p.stderr)[:200]}
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:200]}


def digest_run_cmd(args: argparse.Namespace) -> int:
    cfg = digest_load()
    force = bool(getattr(args, "force", False))
    if _in_quiet_hours() and not force:
        print(json.dumps({"ok": True, "skipped": True, "reason": "quiet_hours"}))
        return 0
    if not digest_is_due(cfg, force=force):
        print(json.dumps({"ok": True, "skipped": True, "reason": "not_due", "last_sent": cfg.get("last_sent")}))
        return 0
    if not cfg.get("email_enabled"):
        print(json.dumps({"ok": True, "skipped": True, "reason": "email_disabled"}))
        return 0
    subject, body = digest_build_body()
    result = digest_send_email(str(cfg.get("email_to") or ""), subject, body)
    if result.get("ok"):
        cfg["last_sent"] = utc_now()
        digest_save(cfg)
        audit_write("digest_sent", None, result.get("to") or "")
    print(json.dumps({"ok": bool(result.get("ok")), "result": result, "subject": subject}, indent=2))
    return 0 if result.get("ok") else 1


def policy_packs_data() -> dict:
    return {
        "agency_office": {
            "label": "Agency / office",
            "rules": [
                {"cidr": "127.0.0.0/8", "action": "allowlist", "source": "any", "label": "Localhost v4"},
                {"cidr": "::1", "action": "allowlist", "source": "any", "label": "Localhost v6"},
            ],
            "note": "Applies localhost allowlist rules. Add your office public CIDR as a custom rule after.",
        },
        "mail_server": {
            "label": "Mail server",
            "rules": [
                {"cidr": "127.0.0.0/8", "action": "allowlist", "source": "any", "label": "Localhost v4"},
                {"cidr": "::1", "action": "allowlist", "source": "any", "label": "Localhost v6"},
            ],
            "note": "Applies localhost allowlist. Keep admin IP allowlisted; prefer CrowdSec mail scenarios.",
        },
        "woocommerce": {
            "label": "WooCommerce / WordPress",
            "rules": [
                {"cidr": "127.0.0.0/8", "action": "allowlist", "source": "any", "label": "Localhost v4"},
                {"cidr": "::1", "action": "allowlist", "source": "any", "label": "Localhost v6"},
            ],
            "note": "Applies localhost allowlist + auto-response. Use FP workflow for payment IPs; Ops Safe browse for checkout tests.",
        },
    }


def save_rules(rules: list) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    (DATA_DIR / "rules.json").write_text(
        json.dumps(list(rules), indent=2), encoding="utf-8"
    )


def policy_pack_apply_cmd(args: argparse.Namespace) -> int:
    pack_id = (args.pack or "").strip()
    packs = policy_packs_data()
    if pack_id not in packs:
        print(json.dumps({"ok": False, "error": "unknown pack", "packs": list(packs)}))
        return 2
    pack = packs[pack_id]
    rules = load_rules()
    upserted = []
    for r in pack.get("rules") or []:
        cidr = str(r.get("cidr") or "").strip()
        if not cidr:
            continue
        action = str(r.get("action") or "allowlist")
        source = str(r.get("source") or "any")
        label = str(r.get("label") or pack.get("label") or pack_id)
        rid = f"pack_{pack_id}_{abs(hash(cidr + action)) % (10**12)}"
        found = False
        for i, existing in enumerate(rules):
            if existing.get("cidr") == cidr and existing.get("action") == action:
                rules[i] = {**existing, "enabled": True, "source": source, "label": label, "id": existing.get("id") or rid}
                found = True
                break
        if not found:
            rules.append({
                "id": rid,
                "cidr": cidr,
                "action": action,
                "source": source,
                "enabled": True,
                "label": label,
                "created_at": utc_now(),
                "pack": pack_id,
            })
        upserted.append(cidr)
        if action == "allowlist":
            class A: pass
            a = A(); a.ip = cidr; a.days = 0
            import io
            from contextlib import redirect_stdout
            buf = io.StringIO()
            with redirect_stdout(buf):
                try:
                    whitelist_add_cmd(a)
                except SystemExit:
                    pass
    save_rules(rules)
    import io
    from contextlib import redirect_stdout
    buf = io.StringIO()
    with redirect_stdout(buf):
        rules_apply_cmd(args)
    applied = {}
    try:
        applied = json.loads(buf.getvalue() or "{}")
    except Exception:
        applied = {"raw": buf.getvalue()[:300]}
    audit_write("policy_pack_apply", None, pack_id)
    print(json.dumps({
        "ok": True,
        "pack": pack_id,
        "label": pack.get("label"),
        "note": pack.get("note"),
        "upserted": upserted,
        "rules_applied": applied,
    }, indent=2))
    return 0


def cron_tick_cmd(args: argparse.Namespace) -> int:
    """Periodic worker: collect → webhooks(via collect) → rollback → email digest."""
    results = {}
    # 1) collect (fires webhooks for new bans/critical)
    class C: pass
    c = C(); c.dry_run = False
    import io
    from contextlib import redirect_stdout
    buf = io.StringIO()
    with redirect_stdout(buf):
        collect_cmd(c)
    try:
        results["collect"] = json.loads(buf.getvalue() or "{}")
    except Exception:
        results["collect"] = {"raw": buf.getvalue()[:300]}
    # 2) allowlist expiry
    buf2 = io.StringIO()
    with redirect_stdout(buf2):
        rollback_run_cmd(args)
    try:
        results["rollback"] = json.loads(buf2.getvalue() or "{}")
    except Exception:
        results["rollback"] = {"raw": buf2.getvalue()[:200]}
    # 3) email digest if due
    class D: pass
    d = D(); d.force = False
    buf3 = io.StringIO()
    with redirect_stdout(buf3):
        digest_run_cmd(d)
    try:
        results["digest"] = json.loads(buf3.getvalue() or "{}")
    except Exception:
        results["digest"] = {"raw": buf3.getvalue()[:200]}
    # 4) retention cleanup (90d)
    class R: pass
    rr = R(); rr.days = 90
    buf4 = io.StringIO()
    with redirect_stdout(buf4):
        try:
            retention_run_cmd(rr)
        except Exception as exc:
            print(json.dumps({"ok": False, "error": str(exc)[:160]}))
    try:
        results["retention"] = json.loads(buf4.getvalue() or "{}")
    except Exception:
        results["retention"] = {"raw": buf4.getvalue()[:200]}
    # 5) refresh CVE intelligence (site feed + WP stable-check + dnf makecache)
    class CR: pass
    cr = CR(); cr.force = False
    buf5 = io.StringIO()
    with redirect_stdout(buf5):
        try:
            cve_db_refresh_cmd(cr)
        except Exception as exc:
            print(json.dumps({"ok": False, "error": str(exc)[:160]}))
    try:
        results["cve_db_refresh"] = json.loads(buf5.getvalue() or "{}")
    except Exception:
        results["cve_db_refresh"] = {"raw": buf5.getvalue()[:200]}
    # 6) under-attack auto revert + light persist scan
    try:
        results["under_attack"] = _under_attack_autoreset()
    except Exception as exc:
        results["under_attack"] = {"error": str(exc)[:120]}
    try:
        import io
        from contextlib import redirect_stdout
        buf6 = io.StringIO()
        with redirect_stdout(buf6):
            persist_scan_cmd(args)
        results["persist_scan"] = json.loads(buf6.getvalue() or "{}")
    except Exception as exc:
        results["persist_scan"] = {"error": str(exc)[:120]}
    print(json.dumps({"ok": True, "cron": results}, indent=2))
    return 0




# === 0.4.2 backlog: bulk, playbook-run, watch alerts, peer-intel, fleet, retention ===

def _parse_ip_list(raw: str) -> list[str]:
    out = []
    for tok in re.split(r"[\s,;]+", raw or ""):
        tok = tok.strip()
        if not tok:
            continue
        try:
            out.append(str(ipaddress.ip_address(tok)))
        except ValueError:
            continue
    # unique preserve order
    seen = set()
    uniq = []
    for ip in out:
        if ip in seen:
            continue
        seen.add(ip)
        uniq.append(ip)
    return uniq


def bulk_unban_cmd(args: argparse.Namespace) -> int:
    ips = _parse_ip_list(getattr(args, "ips", "") or "")
    if not ips:
        print(json.dumps({"ok": False, "error": "no valid ips"}))
        return 2
    results = []
    for ip in ips[:50]:
        class A: pass
        a = A(); a.ip = ip
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            try:
                unban_cmd(a)
            except SystemExit:
                pass
        try:
            results.append({"ip": ip, "result": json.loads(buf.getvalue() or "{}")})
        except Exception:
            results.append({"ip": ip, "raw": buf.getvalue()[:200]})
        audit_write("bulk_unban", ip, "")
    print(json.dumps({"ok": True, "count": len(results), "results": results}, indent=2))
    return 0


def bulk_allow_cmd(args: argparse.Namespace) -> int:
    ips = _parse_ip_list(getattr(args, "ips", "") or "")
    if not ips:
        print(json.dumps({"ok": False, "error": "no valid ips"}))
        return 2
    results = []
    for ip in ips[:50]:
        class A: pass
        a = A(); a.ip = ip; a.days = int(getattr(args, "days", 0) or 0)
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            try:
                whitelist_add_cmd(a)
            except SystemExit:
                pass
        try:
            results.append({"ip": ip, "result": json.loads(buf.getvalue() or "{}")})
        except Exception:
            results.append({"ip": ip, "raw": buf.getvalue()[:200]})
        # also unban
        class B: pass
        b = B(); b.ip = ip
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            try:
                unban_cmd(b)
            except SystemExit:
                pass
        audit_write("bulk_allow", ip, "")
    print(json.dumps({"ok": True, "count": len(results), "results": results}, indent=2))
    return 0


def playbooks_data() -> dict:
    return {
        "wp_cleanup": {
            "label": "WordPress / Woo attack cleanup",
            "steps": [
                "Refresh inbox (collect)",
                "Run lockout-check",
                "Optional: safe-browse store domain 15m",
                "Surface triage critical rows",
            ],
            "actions": [
                {"op": "collect"},
                {"op": "lockout-check"},
                {"op": "safe-browse", "needs": "domain", "minutes": 15},
                {"op": "triage-list"},
            ],
        },
        "ssh_storm": {
            "label": "SSH brute-force storm",
            "steps": [
                "Refresh engines",
                "Lockout-check admin IPs",
                "Optional: watch a top attacker IP",
            ],
            "actions": [
                {"op": "collect"},
                {"op": "lockout-check"},
                {"op": "watch-add", "needs": "ip"},
            ],
        },
        "lockout_recovery": {
            "label": "Admin lockout recovery",
            "steps": [
                "Find allowlisted IPs still banned",
                "Unban them",
                "Re-sync allowlist engines",
            ],
            "actions": [
                {"op": "lockout-unban"},
                {"op": "whitelist-seed"},
            ],
        },
    }


def playbook_run_cmd(args: argparse.Namespace) -> int:
    pid = (getattr(args, "id", None) or getattr(args, "playbook", None) or "").strip()
    packs = playbooks_data()
    if pid not in packs:
        print(json.dumps({"ok": False, "error": "unknown playbook", "playbooks": list(packs)}))
        return 2
    pack = packs[pid]
    domain = (getattr(args, "domain", None) or "").strip()
    ip = (getattr(args, "ip", None) or "").strip()
    ran = []
    import io
    from contextlib import redirect_stdout
    for act in pack.get("actions") or []:
        op = act.get("op")
        needs = act.get("needs")
        if needs == "domain" and not domain:
            ran.append({"op": op, "skipped": True, "reason": "domain required"})
            continue
        if needs == "ip" and not ip:
            ran.append({"op": op, "skipped": True, "reason": "ip required"})
            continue
        buf = io.StringIO()
        try:
            with redirect_stdout(buf):
                if op == "collect":
                    class C: pass
                    c = C(); c.dry_run = False
                    collect_cmd(c)
                elif op == "lockout-check":
                    lockout_check_cmd(args)
                elif op == "lockout-unban":
                    class L: pass
                    buf_l = io.StringIO()
                    with redirect_stdout(buf_l):
                        lockout_check_cmd(L())
                    try:
                        lj = json.loads(buf_l.getvalue() or "{}")
                    except Exception:
                        lj = {}
                    for w in lj.get("warnings") or []:
                        wip = w.get("ip") if isinstance(w, dict) else None
                        if not wip:
                            continue
                        class U: pass
                        u = U(); u.ip = wip
                        buf_u = io.StringIO()
                        with redirect_stdout(buf_u):
                            unban_cmd(u)
                        class W: pass
                        ww = W(); ww.ip = wip; ww.days = 0
                        buf_w = io.StringIO()
                        with redirect_stdout(buf_w):
                            whitelist_add_cmd(ww)
                elif op == "safe-browse":
                    class S: pass
                    s = S(); s.domain = domain; s.minutes = int(act.get("minutes") or 15)
                    safe_browse_cmd(s)
                elif op == "watch-add":
                    class W: pass
                    w = W(); w.ip = ip; w.note = f"playbook:{pid}"
                    watch_add_cmd(w)
                elif op == "triage-list":
                    class T: pass
                    t = T(); t.limit = 30
                    triage_list_cmd(t)
                elif op == "whitelist-seed":
                    whitelist_seed_cmd(args)
                else:
                    ran.append({"op": op, "skipped": True, "reason": "unknown op"})
                    continue
            try:
                out = json.loads(buf.getvalue() or "{}")
            except Exception:
                out = {"raw": buf.getvalue()[:300]}
            ran.append({"op": op, "ok": True, "result": out})
        except Exception as exc:
            ran.append({"op": op, "ok": False, "error": str(exc)[:200]})
    audit_write("playbook_run", ip or None, pid)
    print(json.dumps({"ok": True, "playbook": pid, "label": pack.get("label"), "ran": ran}, indent=2))
    return 0


def peer_intel_cmd(args: argparse.Namespace) -> int:
    """Local peer intel: IPs hitting multiple hosts/sources on this server."""
    limit = int(getattr(args, "limit", 50) or 50)
    conn = ensure_data()
    rows = conn.execute(
        "SELECT ip, COUNT(*) as c, COUNT(DISTINCT source) as sources, "
        "COUNT(DISTINCT COALESCE(target,'')) as targets, MAX(ts) as last_ts "
        "FROM events WHERE ip IS NOT NULL AND ip != '' "
        "GROUP BY ip HAVING sources > 1 OR targets > 1 OR c >= 5 "
        "ORDER BY c DESC LIMIT ?",
        (limit,),
    ).fetchall()
    out = []
    for ip, c, sources, targets, last_ts in rows:
        hosts = conn.execute(
            "SELECT DISTINCT target FROM events WHERE ip=? AND target IS NOT NULL AND target != '' LIMIT 12",
            (ip,),
        ).fetchall()
        srcs = conn.execute(
            "SELECT DISTINCT source FROM events WHERE ip=? LIMIT 8",
            (ip,),
        ).fetchall()
        out.append({
            "ip": ip,
            "events": c,
            "source_count": sources,
            "target_count": targets,
            "last_ts": last_ts,
            "sources": [r[0] for r in srcs],
            "targets": [r[0] for r in hosts if r[0]],
            "score": int(c) + int(sources) * 5 + int(targets) * 3,
        })
    out.sort(key=lambda x: -x["score"])
    conn.close()
    print(json.dumps({"ok": True, "scope": "local_host", "items": out}, indent=2))
    return 0


def fleet_load() -> list:
    items = _json_file("fleet.json", [])
    return items if isinstance(items, list) else []


def fleet_save(items: list) -> None:
    _save_json("fleet.json", items)


def fleet_list_cmd(_: argparse.Namespace) -> int:
    print(json.dumps({"ok": True, "servers": fleet_load()}, indent=2))
    return 0


def fleet_add_cmd(args: argparse.Namespace) -> int:
    name = (args.name or "").strip()[:64]
    url = (args.url or "").strip()
    token = (args.token or "").strip()
    if not name or not url.startswith("https://"):
        print(json.dumps({"ok": False, "error": "name and https url required"}))
        return 2
    ok_url, why = safe_outbound_url(url)
    if not ok_url:
        print(json.dumps({"ok": False, "error": "url blocked: " + why}))
        return 2
    items = [x for x in fleet_load() if x.get("name") != name]
    items.append({"name": name, "url": url, "token": token, "added_at": utc_now()})
    fleet_save(items)
    try:
        (DATA_DIR / "fleet.json").chmod(0o600)
    except Exception:
        pass
    audit_write("fleet_add", None, name)
    print(json.dumps({"ok": True, "servers": items}, indent=2))
    return 0


def fleet_remove_cmd(args: argparse.Namespace) -> int:
    name = (args.name or "").strip()
    items = [x for x in fleet_load() if x.get("name") != name]
    fleet_save(items)
    audit_write("fleet_remove", None, name)
    print(json.dumps({"ok": True, "servers": items}, indent=2))
    return 0


def fleet_poll_cmd(_: argparse.Namespace) -> int:
    results = []
    for s in fleet_load():
        url = s.get("url") or ""
        token = s.get("token") or ""
        full = url
        if "view=" not in full:
            full = f"{full}{('&' if '?' in full else '?')}view=summary"
        entry = {"name": s.get("name"), "url": url, "ok": False}
        headers = {"User-Agent": "AttackInbox-Fleet/MK"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            with safe_urlopen(full, headers=headers, timeout=8, method="GET") as resp:
                raw = resp.read(262144).decode("utf-8", errors="replace")
                entry["status_code"] = resp.getcode()
                try:
                    entry["data"] = json.loads(raw)
                    entry["ok"] = bool(entry["data"].get("ok", True))
                except Exception:
                    entry["raw"] = raw[:300]
        except Exception as exc:
            entry["error"] = str(exc)[:200]
        results.append(entry)
    # always include local summary
    local = {"name": "local", "ok": True, "data": {}}
    try:
        conn = ensure_data()
        active = conn.execute("SELECT COUNT(*) FROM events WHERE status='active'").fetchone()[0]
        conn.close()
        local["data"] = {"ok": True, "active_events": active, "product": "Attack Inbox", "scope": "local"}
    except Exception as exc:
        local = {"name": "local", "ok": False, "error": str(exc)[:120]}
    print(json.dumps({"ok": True, "local": local, "remotes": results}, indent=2))
    return 0


def retention_run_cmd(args: argparse.Namespace) -> int:
    days = int(getattr(args, "days", 0) or 0)
    if days <= 0:
        days = 90
    days = max(1, min(365, days))
    cutoff = datetime.now(timezone.utc).timestamp() - days * 86400
    cutoff_ts = datetime.fromtimestamp(cutoff, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = ensure_data()
    cur = conn.execute("SELECT COUNT(*) FROM events WHERE ts < ?", (cutoff_ts,))
    n = cur.fetchone()[0]
    conn.execute("DELETE FROM events WHERE ts < ?", (cutoff_ts,))
    conn.execute("DELETE FROM audit WHERE ts < ?", (cutoff_ts,))
    conn.commit()
    conn.close()
    audit_write("retention_run", None, f"days={days} removed~{n}")
    print(json.dumps({"ok": True, "days": days, "cutoff": cutoff_ts, "removed_events": n}, indent=2))
    return 0


def watch_alert_on_new_events(started: str) -> list:
    """Fire webhook when a watched IP appears in newly collected events."""
    watched = _json_file("watched.json", [])
    if not isinstance(watched, list) or not watched:
        return []
    watch_ips = {str(w.get("ip")) for w in watched if isinstance(w, dict) and w.get("ip")}
    if not watch_ips:
        return []
    conn = ensure_data()
    cur = conn.execute(
        "SELECT id, ts, source, action, ip, reason, status FROM events WHERE created_at >= ? AND ip IS NOT NULL",
        (started,),
    )
    fired = []
    seen = set()
    for r in cur.fetchall():
        ip = r[4]
        if ip not in watch_ips or ip in seen:
            continue
        seen.add(ip)
        note = next((w.get("note") for w in watched if w.get("ip") == ip), "")
        fired.append(webhook_fire("watch", {
            "ip": ip,
            "note": note,
            "event": {"id": r[0], "ts": r[1], "source": r[2], "action": r[3], "reason": r[5], "status": r[6]},
        }))
    conn.close()
    return fired



def _systemd_active(unit: str) -> bool:
    code, out, _ = run_cmd(["systemctl", "is-active", unit])
    return code == 0 and (out or "").strip() == "active"


def _sshd_setting(key: str) -> str | None:
    path = Path("/etc/ssh/sshd_config")
    if not path.exists():
        return None
    val = None
    try:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split(None, 1)
            if len(parts) == 2 and parts[0].lower() == key.lower():
                val = parts[1].strip()
    except Exception:
        return None
    # drop-ins
    d = Path("/etc/ssh/sshd_config.d")
    if d.is_dir():
        try:
            for f in sorted(d.glob("*.conf")):
                for line in f.read_text(encoding="utf-8", errors="ignore").splitlines():
                    s = line.strip()
                    if not s or s.startswith("#"):
                        continue
                    parts = s.split(None, 1)
                    if len(parts) == 2 and parts[0].lower() == key.lower():
                        val = parts[1].strip()
        except Exception:
            pass
    return val


def _package_cve_scan(timeout: int = 45) -> dict:
    """
    Defensive OS package CVE / security-errata scan via dnf/yum updateinfo.
    Not a web/app pentest and does not probe or exploit services.
    """
    out: dict = {
        "ok": False,
        "engine": None,
        "cve_count": 0,
        "important": 0,
        "moderate": 0,
        "low": 0,
        "critical": 0,
        "advisory_count": 0,
        "items": [],
        "detail": "package manager updateinfo unavailable",
    }
    mgr = None
    for cand in ("dnf", "yum"):
        if which(cand):
            mgr = cand
            break
    if not mgr:
        out["detail"] = "dnf/yum not found"
        return out

    out["engine"] = mgr
    # Refresh metadata at most every 12h so package CVEs stay current without plugin updates.
    meta_stamp = DATA_DIR / "dnf_makecache.ts"
    need_meta = True
    try:
        if meta_stamp.is_file() and (time.time() - meta_stamp.stat().st_mtime) < 12 * 3600:
            need_meta = False
    except Exception:
        need_meta = True
    if need_meta:
        run_cmd([mgr, "makecache"], timeout=180)
        try:
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            meta_stamp.write_text(utc_now(), encoding="utf-8")
        except Exception:
            pass
    cmds = [
        [mgr, "updateinfo", "list", "cves"],
        [mgr, "-C", "updateinfo", "list", "cves"],
    ]
    raw = ""
    code = 1
    for cmd in cmds:
        code, raw, err = run_cmd(cmd, timeout=timeout)
        if code == 0 and (raw or "").strip():
            break
        if code == 0:
            break
        out["detail"] = (err or raw or "updateinfo failed")[:160]

    if code != 0:
        return out

    # Lines like: CVE-2025-39806   Important/Sec.  openssl-...
    cves: dict[str, dict] = {}
    for line in (raw or "").splitlines():
        s = line.strip()
        if not s.upper().startswith("CVE-"):
            continue
        parts = s.split()
        if len(parts) < 2:
            continue
        cve_id = parts[0].upper()
        sev = "unknown"
        pkg = ""
        # severity token often "Important/Sec." or "Moderate/Sec."
        for p in parts[1:]:
            pl = p.lower()
            if "critical" in pl:
                sev = "critical"
                break
            if "important" in pl:
                sev = "important"
                break
            if "moderate" in pl:
                sev = "moderate"
                break
            if "low" in pl:
                sev = "low"
                break
        # package is usually last token
        if len(parts) >= 3:
            pkg = parts[-1]
        prev = cves.get(cve_id)
        rank = {"critical": 4, "important": 3, "moderate": 2, "low": 1, "unknown": 0}
        if not prev or rank.get(sev, 0) > rank.get(prev.get("severity", "unknown"), 0):
            cves[cve_id] = {
                "id": cve_id,
                "severity": sev,
                "package": pkg,
                "nvd": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            }

    # Also count security advisories (ALSA/RHSA) for summary richness
    adv_code, adv_out, _ = run_cmd([mgr, "-C", "updateinfo", "list", "--security"], timeout=timeout)
    if adv_code != 0:
        adv_code, adv_out, _ = run_cmd([mgr, "updateinfo", "list", "--security"], timeout=timeout)
    advisory_count = 0
    if adv_code == 0:
        for line in (adv_out or "").splitlines():
            t = line.strip()
            if t.startswith(("ALSA-", "RHSA-", "CESA-", "ELSA-")):
                advisory_count += 1

    items = sorted(
        cves.values(),
        key=lambda x: (
            -{"critical": 4, "important": 3, "moderate": 2, "low": 1, "unknown": 0}.get(x["severity"], 0),
            x["id"],
        ),
    )
    counts = {"critical": 0, "important": 0, "moderate": 0, "low": 0, "unknown": 0}
    for it in items:
        counts[it.get("severity", "unknown")] = counts.get(it.get("severity", "unknown"), 0) + 1

    out.update({
        "ok": True,
        "cve_count": len(items),
        "critical": counts["critical"],
        "important": counts["important"],
        "moderate": counts["moderate"],
        "low": counts["low"],
        "advisory_count": advisory_count,
        "items": items[:40],
        "detail": (
            f"{len(items)} outstanding CVE(s) via {mgr} updateinfo"
            f" (critical={counts['critical']}, important={counts['important']},"
            f" moderate={counts['moderate']}, low={counts['low']};"
            f" {advisory_count} security advisories)"
            if items
            else f"no outstanding package CVEs in {mgr} updateinfo"
        ),
    })
    return out


# === 0.4.5 easy+medium feature pack (PDF §5) ===

def _distro_info() -> dict:
    os_release = {}
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                os_release[k] = v.strip().strip('"')
    except Exception:
        pass
    id_ = (os_release.get("ID") or "").lower()
    family = "rhel"
    if id_ in {"debian", "ubuntu"} or "debian" in (os_release.get("ID_LIKE") or "").lower():
        family = "debian"
    elif id_ in {"almalinux", "rocky", "rhel", "centos", "fedora"} or "rhel" in (os_release.get("ID_LIKE") or "").lower():
        family = "rhel"
    pkg = "apt" if family == "debian" else "dnf"
    return {
        "id": id_ or "unknown",
        "name": os_release.get("PRETTY_NAME") or os_release.get("NAME") or "unknown",
        "family": family,
        "pkg": pkg,
        "modsec_candidates": (
            [
                "/etc/modsecurity/modsecurity.conf",
                "/etc/apache2/mods-available/security2.conf",
                "/etc/nginx/modsec/main.conf",
            ]
            if family == "debian"
            else [
                "/etc/httpd/conf/modsecurity.d/rules/tortix",
                "/etc/httpd/conf.d/mod_security.conf",
                "/etc/nginx/conf.d/modsecurity.conf",
            ]
        ),
    }


def health_check_cmd(_: argparse.Namespace) -> int:
    """#24 Health / Diagnostics (Free)."""
    helper_path = Path("/usr/local/psa/var/modules/attack-inbox/bin/attack-inbox-helper.py")
    sbin_path = Path("/usr/local/psa/admin/sbin/modules/attack-inbox/ai-helper")
    cron_path = Path("/etc/cron.d/attack-inbox")
    checks = []

    def add(id_, title, ok, detail):
        checks.append({"id": id_, "title": title, "ok": bool(ok), "detail": detail})

    add("ai_helper_sbin", "callSbin ai-helper present", sbin_path.is_file(), str(sbin_path))
    add("helper_py", "Helper python installed", helper_path.is_file(), str(helper_path if helper_path.is_file() else Path(__file__)))
    add("cron", "Cron worker installed", cron_path.is_file(), str(cron_path) if cron_path.is_file() else "missing")
    add("data_dir", "Data directory writable", DATA_DIR.is_dir() and os.access(DATA_DIR, os.W_OK), str(DATA_DIR))

    last_collect = None
    db_size = 0
    event_count = 0
    try:
        if DB_PATH.exists():
            db_size = DB_PATH.stat().st_size
            conn = ensure_data()
            event_count = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            row = conn.execute("SELECT MAX(ts) FROM events").fetchone()
            last_collect = row[0] if row else None
            conn.close()
    except Exception as exc:
        last_collect = f"error:{exc}"[:80]

    add("events_db", "Events database", DB_PATH.exists(), f"size={db_size} bytes, events={event_count}, last_ts={last_collect}")

    posture = _json_file("posture_last.json", {})
    score = posture.get("score") if isinstance(posture, dict) else None
    add("posture_cache", "Posture cache", bool(isinstance(posture, dict) and posture.get("ok")), f"score={score}")

    # smoke call local helper status without recursion issues
    st_ok = False
    st_detail = "skipped"
    try:
        code, out, err = run_cmd([sys.executable, str(helper_path if helper_path.is_file() else Path(__file__)), "status"], timeout=12)
        st_ok = code == 0
        st_detail = (out or err or "")[:160]
    except Exception as exc:
        st_detail = str(exc)[:120]
    add("helper_status", "Helper status runs", st_ok, st_detail)

    # support bundle (no secrets)
    bundle = {
        "ts": utc_now(),
        "host": socket.gethostname(),
        "distro": _distro_info(),
        "checks": checks,
        "db_size": db_size,
        "event_count": event_count,
        "last_event_ts": last_collect,
        "posture_score": score,
        "cron_present": cron_path.is_file(),
        "files": {
            "allowlist_count": len(read_allowlist_items()) if callable(globals().get("read_allowlist_items")) else None,
            "webhooks_enabled": bool(webhook_load().get("enabled")),
            "fleet_count": len(fleet_load()) if callable(globals().get("fleet_load")) else 0,
        },
    }
    try:
        _save_json("health_last.json", bundle)
        # secret-free diag dump
        diag = DATA_DIR / "diag_bundle.json"
        safe = dict(bundle)
        diag.write_text(json.dumps(safe, indent=2), encoding="utf-8")
        diag.chmod(0o600)
    except Exception:
        pass

    ok = all(c["ok"] for c in checks if c["id"] in {"ai_helper_sbin", "cron", "data_dir"})
    print(json.dumps({"ok": ok, "product": "Attack Inbox", "scan": "health", "checks": checks, "bundle": bundle}, indent=2))
    return 0 if ok else 1


def _ssl_headers_for_domain(domain: str) -> dict:
    import ssl
    import urllib.request
    out = {
        "domain": domain,
        "ok": False,
        "https": False,
        "tls_version": None,
        "cert_days_left": None,
        "headers": {},
        "findings": [],
    }
    domain = (domain or "").strip().strip(".")
    if not domain:
        return out
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    url = f"https://{domain}/"
    try:
        req = urllib.request.Request(url, method="GET", headers={"User-Agent": "AttackInbox-SSL/1.0"})
        with urllib.request.urlopen(req, timeout=8, context=ctx) as resp:
            out["https"] = True
            out["ok"] = True
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            want = [
                "strict-transport-security",
                "content-security-policy",
                "x-frame-options",
                "x-content-type-options",
                "referrer-policy",
            ]
            for h in want:
                out["headers"][h] = hdrs.get(h)
                if not hdrs.get(h):
                    out["findings"].append({"id": f"hdr_{h}", "title": f"Missing {h}", "severity": "medium"})
            # cert expiry via another connect
    except Exception as exc:
        out["findings"].append({"id": "https", "title": "HTTPS probe failed", "severity": "high", "detail": str(exc)[:120]})
        # try http redirect hint
        try:
            req = urllib.request.Request(f"http://{domain}/", method="GET", headers={"User-Agent": "AttackInbox-SSL/1.0"})
            with urllib.request.urlopen(req, timeout=6, context=ctx) as resp:
                loc = resp.headers.get("Location") or ""
                if not str(loc).startswith("https://"):
                    out["findings"].append({"id": "http_redirect", "title": "HTTP does not redirect to HTTPS", "severity": "medium"})
        except Exception:
            pass
    # cert days via openssl (portable)
    try:
        code, o, _ = run_cmd(
            ["bash", "-lc", f"echo | openssl s_client -servername {domain} -connect {domain}:443 2>/dev/null | openssl x509 -noout -enddate"],
            timeout=10,
        )
        m = re.search(r"notAfter=(.+)", o or "")
        if m:
            out["headers"]["notAfter"] = m.group(1).strip()
            try:
                exp = datetime.strptime(m.group(1).strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days = int((exp - datetime.now(timezone.utc)).total_seconds() // 86400)
                out["cert_days_left"] = days
                if days < 14:
                    out["findings"].append({
                        "id": "cert_expiring",
                        "title": f"Certificate expires in {days}d",
                        "severity": "high" if days < 7 else "medium",
                    })
            except Exception:
                pass
    except Exception as exc:
        out.setdefault("cert_error", str(exc)[:100])
    return out


def _php_ini_flags() -> dict:
    flags = {}
    code, out, _ = run_cmd(["php", "-i"], timeout=10)
    text = out or ""
    for key in ("display_errors", "allow_url_fopen", "allow_url_include", "expose_php", "open_basedir", "disable_functions"):
        m = re.search(rf"^{re.escape(key)}\s*=>\s*([^\n]+)", text, re.M)
        if m:
            flags[key] = m.group(1).strip().split("=>")[-1].strip()
    # version
    c2, o2, _ = run_cmd(["php", "-v"], timeout=5)
    flags["php_version"] = (o2 or "").splitlines()[0] if o2 else None
    return flags


def harden_scan_cmd(args: argparse.Namespace) -> int:
    """Combined easy scans: exposure+#6, php+#8, ssl+#10, panel+#11, ftp/ssh+#13, host+#14, distro+#26."""
    distro = _distro_info()
    findings = []
    domains = _plesk_docroots()
    limit = max(1, min(40, int(getattr(args, "limit", 15) or 15)))

    # expand exposure patterns into temporary list merge
    extra_patterns = [
        (".git/HEAD", "Git HEAD exposed"),
        (".svn/entries", "SVN metadata"),
        (".DS_Store", "macOS folder metadata"),
        (".htpasswd", "HTTP password file"),
        ("adminer.php", "Adminer DB manager"),
        ("adminer-4.php", "Adminer DB manager"),
        ("debug.log", "Debug log"),
        ("error_log", "PHP/web error log"),
        ("backup.zip", "Backup archive in web root"),
        ("backup.sql", "SQL dump in web root"),
        ("dump.sql", "SQL dump in web root"),
        ("xmlrpc.php", "WordPress xmlrpc endpoint"),
        ("server-status", "Apache server-status"),
        ("server-info", "Apache server-info"),
    ]

    exposure = []
    ssl_rows = []
    php_sites = []
    for row in domains[:limit]:
        domain = row["domain"]
        docroot = Path(row["docroot"])
        if not docroot.is_dir():
            continue
        # extra exposure probes
        for rel, why in extra_patterns:
            p = docroot / rel
            if not p.exists() and rel not in {"xmlrpc.php", "server-status", "server-info"}:
                # still probe xmlrpc if WP
                if rel == "xmlrpc.php" and not (docroot / "wp-login.php").exists() and not (docroot / "xmlrpc.php").exists():
                    continue
                if rel.startswith("server-") or rel == "xmlrpc.php":
                    probe = _http_probe_path(domain, rel)
                    if probe.get("web_accessible"):
                        exposure.append({
                            "domain": domain, "path": rel, "title": f"Web-exposed: {rel}",
                            "detail": why, "severity": "high", "url": probe.get("url"),
                        })
                continue
            if p.exists() or rel in {"xmlrpc.php"}:
                probe = _http_probe_path(domain, rel) if domain else {"web_accessible": False, "detail": "no domain"}
                if probe.get("web_accessible"):
                    exposure.append({
                        "domain": domain, "path": rel, "title": f"Web-exposed: {rel}",
                        "detail": why, "severity": "critical" if rel.endswith((".sql", ".zip")) or ".git" in rel else "high",
                        "url": probe.get("url"),
                    })
        # ssl/headers
        ssl_rows.append(_ssl_headers_for_domain(domain))
        # per-domain php hint via .user.ini / php.ini in docroot
        user_ini = docroot / ".user.ini"
        php_info = {"domain": domain, "user_ini": user_ini.exists()}
        if user_ini.exists():
            try:
                txt = user_ini.read_text(encoding="utf-8", errors="replace")[:2000]
                if "display_errors" in txt and "On" in txt:
                    findings.append({"id": "php_display_errors", "domain": domain, "title": "display_errors in .user.ini", "severity": "medium"})
            except Exception:
                pass
        php_sites.append(php_info)

    php_flags = _php_ini_flags()
    php_findings = []
    if str(php_flags.get("display_errors", "")).lower() in {"on", "1"}:
        php_findings.append({"id": "display_errors", "title": "PHP display_errors is On", "severity": "medium", "fix": "Set display_errors=Off in production"})
    if str(php_flags.get("allow_url_fopen", "")).lower() in {"on", "1"}:
        php_findings.append({"id": "allow_url_fopen", "title": "allow_url_fopen is On", "severity": "low", "fix": "Disable unless required"})
    if str(php_flags.get("allow_url_include", "")).lower() in {"on", "1"}:
        php_findings.append({"id": "allow_url_include", "title": "allow_url_include is On", "severity": "high", "fix": "Set allow_url_include=Off"})
    if str(php_flags.get("expose_php", "")).lower() in {"on", "1"}:
        php_findings.append({"id": "expose_php", "title": "expose_php is On", "severity": "low", "fix": "Set expose_php=Off"})
    ver = php_flags.get("php_version") or ""
    if re.search(r"PHP 5\.|PHP 7\.[0-3]\b", ver):
        php_findings.append({"id": "php_eol", "title": f"Possibly EOL PHP: {ver}", "severity": "high", "fix": "Upgrade PHP to a supported release"})

    # Panel hardening (#11) — read-only signals
    panel = []
    for path, title, sev in [
        ("/usr/local/psa/admin/conf/panel.ini", "Plesk panel.ini present", "info"),
    ]:
        panel.append({"path": path, "exists": Path(path).exists(), "title": title, "severity": sev})
    # weak: check if ssh root still yes (already in posture) + ftp
    ftp = []
    pure = Path("/etc/pure-ftpd/pure-ftpd.conf")
    vsftpd = Path("/etc/vsftpd/vsftpd.conf")
    for conf in (pure, vsftpd):
        if not conf.exists():
            continue
        txt = conf.read_text(encoding="utf-8", errors="replace")
        tls = ("TLS" in txt and "1" in txt) or ("ssl_enable=YES" in txt.lower())
        ftp.append({"config": str(conf), "tls_hint": tls, "title": "FTP config TLS", "ok": tls})
        if not tls:
            findings.append({"id": "ftp_tls", "title": f"FTP TLS weak/unknown in {conf.name}", "severity": "medium"})

    # Host extras (#14)
    host = []
    selinux = Path("/etc/selinux/config")
    if selinux.exists():
        txt = selinux.read_text(encoding="utf-8", errors="replace")
        enforcing = "SELINUX=enforcing" in txt.replace(" ", "")
        host.append({"id": "selinux", "ok": enforcing, "detail": "enforcing" if enforcing else txt.strip()[:80]})
    else:
        # debian often AppArmor
        host.append({"id": "selinux", "ok": True, "partial": True, "detail": "no SELinux config (check AppArmor on Debian)"})
    auto = _systemd_active("dnf-automatic.timer") or _systemd_active("yum-cron") or Path("/etc/apt/apt.conf.d/20auto-upgrades").exists()
    host.append({"id": "auto_updates", "ok": auto, "detail": "auto security updates timer/config present" if auto else "no auto-update timer detected"})
    needs_reboot = Path("/var/run/reboot-required").exists() or Path("/usr/bin/needs-restarting").exists() and run_cmd(["needs-restarting", "-r"], timeout=8)[0] == 1
    host.append({"id": "reboot_needed", "ok": not needs_reboot, "detail": "reboot required" if needs_reboot else "no reboot flag"})
    # mysql bind
    my_cnf = Path("/etc/my.cnf")
    if my_cnf.exists():
        t = my_cnf.read_text(encoding="utf-8", errors="replace")
        bad = "bind-address=0.0.0.0" in t.replace(" ", "") or "bind-address = 0.0.0.0" in t
        host.append({"id": "mysql_bind", "ok": not bad, "detail": "MySQL may listen on 0.0.0.0" if bad else "no obvious 0.0.0.0 bind in my.cnf"})

    # SSH authorized_keys count (#13 extra)
    ssh = {
        "permit_root": _sshd_setting("PermitRootLogin"),
        "password_auth": _sshd_setting("PasswordAuthentication"),
        "authorized_keys_roots": [],
    }
    for ak in Path("/root/.ssh").glob("authorized_keys*"):
        try:
            n = len([ln for ln in ak.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip() and not ln.startswith("#")])
            ssh["authorized_keys_roots"].append({"path": str(ak), "keys": n})
        except Exception:
            pass

    out = {
        "ok": True,
        "product": "Attack Inbox",
        "scan": "harden",
        "distro": distro,
        "exposure": exposure,
        "ssl": ssl_rows,
        "php": {"cli": php_flags, "findings": php_findings, "sites": php_sites},
        "panel": panel,
        "ftp": ftp,
        "host": host,
        "ssh": ssh,
        "findings": findings + php_findings,
        "ts": utc_now(),
    }
    try:
        _save_json("harden_last.json", out)
    except Exception:
        pass
    print(json.dumps(out, indent=2))
    return 0


def fim_baseline_cmd(args: argparse.Namespace) -> int:
    """#2 File integrity baseline for WP/Joomla cores + key files."""
    domains = _plesk_docroots()
    limit = max(1, min(30, int(getattr(args, "limit", 10) or 10)))
    baseline = _json_file("fim_baseline.json", {"sites": {}})
    if not isinstance(baseline, dict):
        baseline = {"sites": {}}
    sites = baseline.setdefault("sites", {})
    watched = ["index.php", ".htaccess", "wp-config.php", "wp-login.php", "configuration.php"]
    updated = 0
    for row in domains[:limit]:
        domain = row["domain"]
        docroot = Path(row["docroot"])
        entry = {"docroot": str(docroot), "files": {}, "ts": utc_now()}
        for rel in watched:
            p = docroot / rel
            if not p.is_file():
                continue
            st = p.stat()
            entry["files"][rel] = {
                "sha256": _sha256_file(p),
                "size": st.st_size,
                "mtime": int(st.st_mtime),
            }
        # WP core sample
        for rel in ["wp-includes/version.php", "wp-admin/index.php"]:
            p = docroot / rel
            if p.is_file():
                st = p.stat()
                entry["files"][rel] = {"sha256": _sha256_file(p), "size": st.st_size, "mtime": int(st.st_mtime)}
        sites[domain] = entry
        updated += 1
    baseline["ts"] = utc_now()
    _save_json("fim_baseline.json", baseline)
    print(json.dumps({"ok": True, "updated": updated, "sites": len(sites)}, indent=2))
    return 0


def _sha256_file(path: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def fim_scan_cmd(args: argparse.Namespace) -> int:
    """#2 Compare against baseline."""
    baseline = _json_file("fim_baseline.json", {})
    sites = (baseline or {}).get("sites") or {}
    if not sites:
        print(json.dumps({"ok": False, "error": "no baseline — run fim-baseline first"}))
        return 2
    changes = []
    for domain, entry in sites.items():
        docroot = Path(entry.get("docroot") or "")
        for rel, meta in (entry.get("files") or {}).items():
            p = docroot / rel
            if not p.is_file():
                changes.append({"domain": domain, "path": rel, "change": "missing", "severity": "high"})
                continue
            cur = _sha256_file(p)
            if cur != meta.get("sha256"):
                changes.append({
                    "domain": domain, "path": rel, "change": "modified",
                    "severity": "critical" if rel in {"wp-config.php", "index.php", ".htaccess"} else "high",
                    "old": meta.get("sha256"), "new": cur,
                })
    out = {"ok": True, "changes": changes, "count": len(changes), "ts": utc_now()}
    _save_json("fim_last.json", out)
    print(json.dumps(out, indent=2))
    return 0


def persist_scan_cmd(_: argparse.Namespace) -> int:
    """#3 Persistence signals (read-only)."""
    findings = []
    # new-ish cron files
    for base in (Path("/etc/cron.d"), Path("/var/spool/cron"), Path("/var/spool/cron/crontabs")):
        if not base.exists():
            continue
        for p in base.rglob("*"):
            if not p.is_file():
                continue
            try:
                age_h = (time.time() - p.stat().st_mtime) / 3600.0
            except Exception:
                continue
            if age_h <= 72 and p.name != "attack-inbox":
                findings.append({"type": "cron", "path": str(p), "age_hours": round(age_h, 1), "severity": "medium"})
    # authorized_keys mtime
    for p in Path("/home").glob("*/.ssh/authorized_keys"):
        try:
            age_h = (time.time() - p.stat().st_mtime) / 3600.0
            if age_h <= 72:
                findings.append({"type": "authorized_keys", "path": str(p), "age_hours": round(age_h, 1), "severity": "high"})
        except Exception:
            pass
    root_ak = Path("/root/.ssh/authorized_keys")
    if root_ak.exists():
        age_h = (time.time() - root_ak.stat().st_mtime) / 3600.0
        if age_h <= 72:
            findings.append({"type": "authorized_keys", "path": str(root_ak), "age_hours": round(age_h, 1), "severity": "critical"})
    # auto_prepend_file in php.ini / user.ini samples
    for row in _plesk_docroots()[:20]:
        for name in (".user.ini", ".htaccess"):
            p = Path(row["docroot"]) / name
            if not p.is_file():
                continue
            try:
                txt = p.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            if "auto_prepend_file" in txt or "auto_append_file" in txt:
                findings.append({"type": "php_prepend", "domain": row["domain"], "path": str(p), "severity": "critical"})
            if name == ".htaccess" and re.search(r"php_value\s+auto_prepend_file", txt, re.I):
                findings.append({"type": "htaccess_prepend", "domain": row["domain"], "path": str(p), "severity": "critical"})
    out = {"ok": True, "findings": findings, "count": len(findings), "ts": utc_now()}
    _save_json("persist_last.json", out)
    print(json.dumps(out, indent=2))
    return 0


def wp_deep_audit_cmd(args: argparse.Namespace) -> int:
    """#7 WordPress deep audit (Pro)."""
    domains = _plesk_docroots()
    limit = max(1, min(30, int(getattr(args, "limit", 15) or 15)))
    sites = []
    for row in domains[:limit]:
        docroot = Path(row["docroot"])
        if not (docroot / "wp-config.php").exists() and not (docroot / "wp-login.php").exists():
            continue
        site = {"domain": row["domain"], "docroot": str(docroot), "plugins": [], "themes": [], "findings": []}
        # version
        ver_php = docroot / "wp-includes/version.php"
        if ver_php.exists():
            m = re.search(r"\$wp_version\s*=\s*'([^']+)'", ver_php.read_text(encoding="utf-8", errors="replace"))
            if m:
                site["wp_version"] = m.group(1)
        # plugins
        plug_dir = docroot / "wp-content/plugins"
        if plug_dir.is_dir():
            for p in sorted(plug_dir.iterdir()):
                if not p.is_dir():
                    continue
                active_hint = True
                site["plugins"].append({"slug": p.name, "path": str(p)})
        theme_dir = docroot / "wp-content/themes"
        if theme_dir.is_dir():
            for p in sorted(theme_dir.iterdir()):
                if p.is_dir() and p.name not in {"index.php"}:
                    site["themes"].append({"slug": p.name})
        cfg = docroot / "wp-config.php"
        if cfg.exists():
            txt = cfg.read_text(encoding="utf-8", errors="replace")
            if "DISALLOW_FILE_EDIT" not in txt:
                site["findings"].append({"id": "file_edit", "title": "DISALLOW_FILE_EDIT not set", "severity": "medium"})
            if re.search(r"table_prefix\s*=\s*'wp_'", txt):
                site["findings"].append({"id": "table_prefix", "title": "Default table_prefix wp_", "severity": "low"})
        # admins via DB is heavy — count users in usermeta if wp-config readable is skipped
        site["plugin_count"] = len(site["plugins"])
        site["theme_count"] = len(site["themes"])
        sites.append(site)
    out = {"ok": True, "sites": sites, "count": len(sites), "ts": utc_now()}
    _save_json("wp_deep_last.json", out)
    print(json.dumps(out, indent=2))
    return 0


def perms_audit_cmd(args: argparse.Namespace) -> int:
    """#9 File permissions audit (world-writable / 777). Symlinks are never followed or fixed."""
    domains = _plesk_docroots()
    limit = max(1, min(20, int(getattr(args, "limit", 10) or 10)))
    bad = []
    for row in domains[:limit]:
        docroot = Path(row["docroot"])
        if not docroot.is_dir() or docroot.is_symlink():
            continue
        # shallow walk — lstat / skip symlinks (tenant-controlled link → root chmod risk)
        try:
            for p in list(docroot.rglob("*"))[:4000]:
                try:
                    if p.is_symlink():
                        continue
                    mode = p.lstat().st_mode & 0o777
                except Exception:
                    continue
                if mode == 0o777 or (mode & 0o002):
                    bad.append({
                        "domain": row["domain"],
                        "path": str(p),
                        "mode": oct(mode),
                        "severity": "high" if mode == 0o777 else "medium",
                    })
                    if len(bad) >= 200:
                        break
        except Exception:
            continue
        if len(bad) >= 200:
            break
    out = {"ok": True, "items": bad, "count": len(bad), "ts": utc_now()}
    if getattr(args, "fix", False):
        fixed = []
        for it in bad[:100]:
            p = Path(it["path"])
            try:
                if p.is_symlink():
                    continue
                # Resolve only within original docroot containment
                resolved = p.resolve()
                # ensure path still under a known docroot
                ok_root = False
                for row in domains[:limit]:
                    root = Path(row["docroot"]).resolve()
                    try:
                        resolved.relative_to(root)
                        ok_root = True
                        break
                    except ValueError:
                        continue
                if not ok_root:
                    continue
                if resolved.is_dir():
                    os.chmod(resolved, 0o755, follow_symlinks=False)
                else:
                    os.chmod(resolved, 0o644, follow_symlinks=False)
                fixed.append(str(resolved))
            except Exception:
                pass
        out["fixed"] = fixed
        out["fixed_count"] = len(fixed)
        audit_write("perms_fix", None, f"fixed {len(fixed)}")
    _save_json("perms_last.json", out)
    print(json.dumps(out, indent=2))
    return 0


def login_audit_cmd(_: argparse.Namespace) -> int:
    """#12 Plesk/panel login audit with geo when possible."""
    paths = [
        Path("/var/log/plesk/panel.log"),
        Path("/usr/local/psa/admin/logs/panel.log"),
        Path("/var/log/secure"),
        Path("/var/log/auth.log"),
    ]
    events = []
    ip_re = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")
    for path in paths:
        if not path.exists():
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[-400:]
        except Exception:
            continue
        for ln in lines:
            low = ln.lower()
            if not any(k in low for k in ("login", "logged in", "authentication failure", "failed password", "accepted password", "accepted publickey")):
                continue
            m = ip_re.search(ln)
            ip = m.group(1) if m else None
            events.append({"line": ln[:240], "ip": ip, "source": str(path)})
    # geo enrich unique IPs (best-effort, capped)
    geos = {}
    for ip in list({e["ip"] for e in events if e.get("ip")})[:20]:
        try:
            class A: pass
            a = A(); a.ip = ip
            import io
            from contextlib import redirect_stdout
            buf = io.StringIO()
            with redirect_stdout(buf):
                geo_cmd(a)
            geos[ip] = json.loads(buf.getvalue() or "{}")
        except Exception:
            geos[ip] = {}
    for e in events:
        if e.get("ip") and e["ip"] in geos:
            g = geos[e["ip"]]
            e["geo"] = {"country": g.get("country") or g.get("countryCode"), "as": g.get("as") or g.get("org")}
    out = {"ok": True, "events": events[-80:], "count": len(events), "ts": utc_now()}
    _save_json("login_audit_last.json", out)
    print(json.dumps(out, indent=2))
    return 0


def baseline_ports_cmd(args: argparse.Namespace) -> int:
    """#15 Capture or diff listening ports baseline."""
    listeners = []
    code, out, _ = run_cmd(["ss", "-tulpn"], timeout=10)
    if code != 0:
        code, out, _ = run_cmd(["netstat", "-tulpn"], timeout=10)
    for ln in (out or "").splitlines()[1:]:
        parts = ln.split()
        if len(parts) < 5:
            continue
        listeners.append(ln.strip()[:200])
    snap = {"ts": utc_now(), "listeners": sorted(set(listeners))}
    path = DATA_DIR / "ports_baseline.json"
    if getattr(args, "save", False) or not path.exists():
        _save_json("ports_baseline.json", snap)
        print(json.dumps({"ok": True, "saved": True, "count": len(snap["listeners"]), "listeners": snap["listeners"][:80]}, indent=2))
        return 0
    old = _json_file("ports_baseline.json", {"listeners": []})
    old_set = set(old.get("listeners") or [])
    new_set = set(snap["listeners"])
    added = sorted(new_set - old_set)
    removed = sorted(old_set - new_set)
    outj = {"ok": True, "added": added, "removed": removed, "added_count": len(added), "ts": utc_now()}
    _save_json("ports_drift_last.json", outj)
    print(json.dumps(outj, indent=2))
    return 0


def _ip_is_allowlisted(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for item in read_allowlist_items():
        try:
            if "/" in item:
                if addr in ipaddress.ip_network(item, strict=False):
                    return True
            elif str(ipaddress.ip_address(item)) == str(addr):
                return True
        except ValueError:
            continue
    return False


def ban_escalate_cmd(args: argparse.Namespace) -> int:
    """#16 Progressive ban ladder for an IP (hour→day→week→perm)."""
    try:
        ip = validate_ip(getattr(args, "ip", "") or "")
    except Exception:
        ip = ""
    if not ip:
        print(json.dumps({"ok": False, "error": "ip required"}))
        return 2
    try:
        obj = ipaddress.ip_address(ip)
    except ValueError:
        print(json.dumps({"ok": False, "error": "invalid ip"}))
        return 2
    if obj.is_loopback or obj.is_unspecified or obj.is_multicast or obj.is_link_local:
        print(json.dumps({"ok": False, "error": "refusing ban of loopback/link-local/unspecified"}))
        return 2
    if _ip_is_allowlisted(ip):
        print(json.dumps({"ok": False, "error": "ip is on allowlist; unban/allowlist wins"}))
        return 2
    state = _json_file("ban_escalate.json", {})
    if not isinstance(state, dict):
        state = {}
    entry = state.get(ip) or {"level": 0, "history": []}
    level = int(entry.get("level") or 0) + 1
    # seconds
    ladders = {1: 3600, 2: 86400, 3: 604800, 4: 0}
    seconds = ladders.get(level, 0)
    entry["level"] = min(level, 4)
    entry["history"].append({"ts": utc_now(), "level": entry["level"], "seconds": seconds})
    entry["history"] = entry["history"][-20:]
    state[ip] = entry
    _save_json("ban_escalate.json", state)
    # apply via fail2ban banip if available
    applied = []
    if which("fail2ban-client"):
        for jail in ("sshd", "recidive", "plesk-ssh"):
            code, o, e = run_cmd(["fail2ban-client", "set", jail, "banip", ip], timeout=8)
            if code == 0:
                applied.append(jail)
    # crowdsec decision
    if which("cscli"):
        dur = f"{seconds}s" if seconds else "8760h"
        code, o, e = run_cmd(["cscli", "decisions", "add", "--ip", ip, "--duration", dur, "--reason", f"attack-inbox-escalate-L{entry['level']}"], timeout=10)
        applied.append("crowdsec" if code == 0 else f"crowdsec_err")
    audit_write("ban_escalate", ip, f"level={entry['level']}")
    print(json.dumps({"ok": True, "ip": ip, "level": entry["level"], "seconds": seconds, "applied": applied}, indent=2))
    return 0


def under_attack_cmd(args: argparse.Namespace) -> int:
    """#17 Under Attack mode — tighten defenses with auto-revert."""
    minutes = max(5, min(720, int(getattr(args, "minutes", 60) or 60)))
    enable = not getattr(args, "off", False)
    cfg_path = "under_attack.json"
    if not enable:
        cfg = {"enabled": False, "ts": utc_now()}
        _save_json(cfg_path, cfg)
        # best-effort relax: remove temporary f2b ban time override file if we wrote one
        tmp = Path("/etc/fail2ban/jail.d/99-attack-inbox-under-attack.local")
        if tmp.exists():
            try:
                tmp.unlink()
                run_cmd(["fail2ban-client", "reload"], timeout=15)
            except Exception:
                pass
        audit_write("under_attack_off", None, "")
        print(json.dumps({"ok": True, "enabled": False}, indent=2))
        return 0

    until = time.time() + minutes * 60
    cfg = {
        "enabled": True,
        "minutes": minutes,
        "until_ts": datetime.fromtimestamp(until, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ts": utc_now(),
        "actions": [],
    }
    # tighten fail2ban bantime
    f2b = Path("/etc/fail2ban/jail.d/99-attack-inbox-under-attack.local")
    try:
        f2b.write_text(
            "[DEFAULT]\nbantime = 1h\nfindtime = 10m\nmaxretry = 3\n",
            encoding="utf-8",
        )
        run_cmd(["fail2ban-client", "reload"], timeout=15)
        cfg["actions"].append("fail2ban_tighten")
    except Exception as exc:
        cfg["actions"].append(f"fail2ban_err:{exc}"[:80])
    # crowdsec captcha/ban mode hint — enable denser decisions if possible
    if which("cscli"):
        cfg["actions"].append("crowdsec_present")
    # modsec paranoia — write include if tortix path exists
    tortix = Path("/etc/httpd/conf/modsecurity.d/rules/tortix")
    ms = tortix / "98_attack_inbox_under_attack.conf"
    if tortix.is_dir():
        try:
            ms.write_text(
                "# Attack Inbox Under Attack mode\n"
                "SecAction \"id:1999001,phase:1,nolog,pass,setvar:tx.paranoia_level=3\"\n",
                encoding="utf-8",
            )
            cfg["actions"].append("modsec_paranoia_3")
            run_cmd(["httpd", "-t"], timeout=8)
            run_cmd(["systemctl", "reload", "httpd"], timeout=15)
        except Exception as exc:
            cfg["actions"].append(f"modsec_err:{exc}"[:80])
    _save_json(cfg_path, cfg)
    audit_write("under_attack_on", None, f"{minutes}m")
    print(json.dumps({"ok": True, **cfg}, indent=2))
    return 0


def metrics_cmd(_: argparse.Namespace) -> int:
    """#23 Prometheus-style metrics text + JSON."""
    active = 0
    total = 0
    try:
        conn = ensure_data()
        total = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        active = int(conn.execute("SELECT COUNT(*) FROM events WHERE status='active'").fetchone()[0])
        conn.close()
    except Exception:
        pass
    posture = _json_file("posture_last.json", {})
    score = int(posture.get("score") or 0) if isinstance(posture, dict) else 0
    cve = _json_file("site_cve_last.json", {})
    vulns = 0
    if isinstance(cve, dict):
        for s in cve.get("sites") or []:
            vulns += len(s.get("matches") or [])
            vulns += len([x for x in (s.get("sensitive") or []) if x.get("severity") in {"high", "critical"}])
    ua = _json_file("under_attack.json", {})
    lines = [
        "# HELP attack_inbox_active_events Active ban/block events",
        "# TYPE attack_inbox_active_events gauge",
        f"attack_inbox_active_events {active}",
        "# HELP attack_inbox_events_total Stored events",
        "# TYPE attack_inbox_events_total gauge",
        f"attack_inbox_events_total {total}",
        "# HELP attack_inbox_posture_score Host posture score 0-100",
        "# TYPE attack_inbox_posture_score gauge",
        f"attack_inbox_posture_score {score}",
        "# HELP attack_inbox_site_vulns Site CVE/sensitive high findings",
        "# TYPE attack_inbox_site_vulns gauge",
        f"attack_inbox_site_vulns {vulns}",
        "# HELP attack_inbox_under_attack Under attack mode enabled",
        "# TYPE attack_inbox_under_attack gauge",
        f"attack_inbox_under_attack {1 if isinstance(ua, dict) and ua.get('enabled') else 0}",
    ]
    text = "\n".join(lines) + "\n"
    (DATA_DIR / "metrics.prom").write_text(text, encoding="utf-8")
    print(json.dumps({
        "ok": True,
        "active_events": active,
        "events_total": total,
        "posture_score": score,
        "site_vulns": vulns,
        "under_attack": bool(isinstance(ua, dict) and ua.get("enabled")),
        "prometheus": text,
    }, indent=2))
    return 0


def report_monthly_cmd(args: argparse.Namespace) -> int:
    """#21 Monthly summary report (Markdown; PDF-ready text)."""
    domain = (getattr(args, "domain", "") or "").strip()
    brand = _json_file("brand.json", {})
    product = (brand.get("product") if isinstance(brand, dict) else None) or "Attack Inbox"
    vendor = (brand.get("vendor") if isinstance(brand, dict) else None) or "MK"
    # last 30d events
    since = datetime.now(timezone.utc).timestamp() - 30 * 86400
    since_ts = datetime.fromtimestamp(since, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = []
    try:
        conn = ensure_data()
        q = "SELECT ts, source, ip, action, reason, status, target FROM events WHERE ts >= ?"
        params = [since_ts]
        if domain:
            q += " AND (target LIKE ? OR reason LIKE ?)"
            params.extend([f"%{domain}%", f"%{domain}%"])
        q += " ORDER BY ts DESC LIMIT 5000"
        rows = [dict(zip(["ts", "source", "ip", "action", "reason", "status", "target"], r)) for r in conn.execute(q, params).fetchall()]
        conn.close()
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)[:160]}))
        return 1
    active = sum(1 for r in rows if str(r.get("status")).lower() == "active")
    by_src = {}
    for r in rows:
        by_src[r.get("source") or "unknown"] = by_src.get(r.get("source") or "unknown", 0) + 1
    posture = _json_file("posture_last.json", {})
    cve = _json_file("site_cve_last.json", {})
    md = []
    md.append(f"# {product} — Monthly security report")
    md.append(f"Vendor: {vendor}  ")
    md.append(f"Host: {socket.gethostname()}  ")
    md.append(f"Period: last 30 days  ")
    md.append(f"Generated: {utc_now()}  ")
    if domain:
        md.append(f"Domain filter: `{domain}`  ")
    md.append("")
    md.append("## Summary")
    md.append(f"- Events: **{len(rows)}**")
    md.append(f"- Active: **{active}**")
    md.append(f"- Posture score: **{(posture or {}).get('score', 'n/a')}**")
    md.append("")
    md.append("## By source")
    for k, v in sorted(by_src.items(), key=lambda x: -x[1]):
        md.append(f"- {k}: {v}")
    md.append("")
    md.append("## Top IPs")
    ip_c = {}
    for r in rows:
        ip = r.get("ip") or ""
        if ip:
            ip_c[ip] = ip_c.get(ip, 0) + 1
    for ip, n in sorted(ip_c.items(), key=lambda x: -x[1])[:15]:
        md.append(f"- `{ip}` — {n}")
    md.append("")
    if isinstance(cve, dict) and cve.get("sites"):
        md.append("## Site CVE / sensitive highlights")
        for s in (cve.get("sites") or [])[:20]:
            if domain and s.get("domain") != domain:
                continue
            mcount = len(s.get("matches") or [])
            scount = len([x for x in (s.get("sensitive") or []) if x.get("severity") in {"high", "critical"}])
            if mcount or scount:
                md.append(f"- {s.get('domain')}: CVE matches={mcount}, exposed files={scount}")
        md.append("")
    md.append("---")
    md.append(f"Generated by {product} ({vendor})")
    text = "\n".join(md) + "\n"
    out_path = DATA_DIR / ("report_monthly.md" if not domain else f"report_monthly_{re.sub(r'[^a-zA-Z0-9._-]', '_', domain)}.md")
    out_path.write_text(text, encoding="utf-8")
    print(json.dumps({"ok": True, "path": str(out_path), "events": len(rows), "active": active, "markdown": text[:2000]}, indent=2))
    return 0


def _under_attack_autoreset():
    cfg = _json_file("under_attack.json", {})
    if not isinstance(cfg, dict) or not cfg.get("enabled"):
        return None
    until = cfg.get("until_ts")
    if not until:
        return None
    try:
        ts = datetime.strptime(until, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except Exception:
        return None
    if time.time() < ts:
        return {"active": True, "until_ts": until}
    # auto off
    class A: pass
    a = A(); a.off = True; a.minutes = 60
    import io
    from contextlib import redirect_stdout
    buf = io.StringIO()
    with redirect_stdout(buf):
        under_attack_cmd(a)
    return {"active": False, "auto_reverted": True}


def notify_channels_save_cmd(args: argparse.Namespace) -> int:
    """#19 Extra notify channel config (telegram/slack/teams/pagerduty) on webhooks.json."""
    cfg = webhook_load()
    ch = (getattr(args, "channel", "") or "generic").strip().lower()
    if ch not in {"generic", "slack", "telegram", "teams", "pagerduty", "discord"}:
        print(json.dumps({"ok": False, "error": "invalid channel"}))
        return 2
    cfg["channel"] = ch
    if getattr(args, "url", None) is not None:
        cfg["url"] = (args.url or "").strip()
    if getattr(args, "enabled", None) is not None:
        cfg["enabled"] = bool(args.enabled)
    if getattr(args, "token", None) is not None:
        cfg["token"] = (args.token or "").strip()
    if getattr(args, "chat_id", None) is not None:
        cfg["chat_id"] = (args.chat_id or "").strip()
    cfg["dedupe_seconds"] = max(60, min(86400, int(getattr(args, "dedupe_seconds", 300) or 300)))
    _save_json("webhooks.json", cfg)
    print(json.dumps({"ok": True, "config": {k: cfg.get(k) for k in cfg if k != "token"}}, indent=2))
    return 0


def posture_scan_cmd(_: argparse.Namespace) -> int:
    """Defensive host security posture scan + package CVE errata + 0-100 score."""
    checks = []
    recs = []

    def add(id_, title, weight, ok, detail, fix=None, partial=False):
        score = weight if ok else (weight // 2 if partial else 0)
        checks.append({
            "id": id_,
            "title": title,
            "weight": weight,
            "ok": bool(ok),
            "partial": bool(partial) and not ok,
            "score": score,
            "detail": detail,
            "fix": fix,
        })
        if not ok and fix:
            recs.append({"id": id_, "title": title, "fix": fix, "weight": weight})

    # Fail2ban
    f2b_bin = which("fail2ban-client")
    f2b_on = _systemd_active("fail2ban") if f2b_bin else False
    jails = []
    if f2b_on:
        code, out, _ = run_cmd(["fail2ban-client", "status"])
        if code == 0:
            for line in out.splitlines():
                if "Jail list:" in line:
                    jails = [j.strip() for j in line.split(":", 1)[1].replace(",", " ").split() if j.strip()]
    add(
        "fail2ban_running",
        "Fail2ban running",
        12,
        f2b_on,
        f"active jails: {', '.join(jails) or 'none'}" if f2b_on else ("installed but inactive" if f2b_bin else "not installed"),
        "Install/enable Fail2ban and ensure sshd jail is active.",
    )
    has_ssh = any(j.lower() in {"ssh", "sshd", "plesk-ssh"} or "ssh" in j.lower() for j in jails)
    add(
        "fail2ban_ssh",
        "Fail2ban SSH jail",
        8,
        has_ssh,
        f"ssh-related: {[j for j in jails if 'ssh' in j.lower()]}" if has_ssh else "no ssh jail detected",
        "Enable an SSH jail in Fail2ban / Plesk IP Ban.",
        partial=f2b_on and bool(jails),
    )
    has_rec = any(j.lower() == "recidive" for j in jails)
    add(
        "fail2ban_recidive",
        "Fail2ban recidive jail",
        5,
        has_rec,
        "recidive present" if has_rec else "missing recidive (repeat offender) jail",
        "Enable the recidive jail for repeat attackers.",
        partial=f2b_on,
    )

    # CrowdSec
    cs_bin = which("cscli")
    cs_on = _systemd_active("crowdsec") if cs_bin else False
    cs_detail = "not installed"
    if cs_bin:
        cs_detail = "installed; service " + ("active" if cs_on else "inactive")
        if cs_on:
            c, o, _ = run_cmd(["cscli", "metrics", "-o", "raw"], timeout=8)
            if c != 0:
                c, o, _ = run_cmd(["cscli", "decisions", "list", "-o", "json"], timeout=8)
            cs_detail += "; decisions/metrics reachable" if c == 0 else "; CLI probe failed"
    add(
        "crowdsec_running",
        "CrowdSec running",
        12,
        cs_on,
        cs_detail,
        "Install CrowdSec and enable the agent + firewall bouncer.",
    )
    # bouncer hint
    bouncer_ok = False
    if cs_on:
        c, o, _ = run_cmd(["cscli", "bouncers", "list", "-o", "json"], timeout=8)
        if c == 0:
            try:
                data = json.loads(o or "[]")
                bouncer_ok = isinstance(data, list) and len(data) > 0
                cs_detail = f"{len(data) if isinstance(data, list) else 0} bouncers"
            except Exception:
                bouncer_ok = "bouncer" in (o or "").lower()
        else:
            # package presence
            bouncer_ok = Path("/etc/crowdsec/bouncers").exists()
    add(
        "crowdsec_bouncer",
        "CrowdSec bouncer",
        5,
        bouncer_ok,
        "bouncer registered/present" if bouncer_ok else "no bouncer detected",
        "Install crowdsec-firewall-bouncer (or nginx/apache bouncer).",
        partial=cs_on,
    )

    # ModSecurity
    modsec_log = next((str(p) for p in MODSEC_AUDIT_CANDIDATES if p.exists()), None)
    add(
        "modsec_audit",
        "ModSecurity audit log",
        10,
        bool(modsec_log),
        modsec_log or "audit log not found in common paths",
        "Enable ModSecurity WAF in Plesk and ensure audit logging is on.",
    )
    modsec_al = Path("/etc/httpd/conf/modsecurity.d/rules/tortix/99_attack_inbox_allowlist.conf")
    add(
        "modsec_allowlist_sync",
        "Attack Inbox ModSec allowlist sync",
        5,
        modsec_al.exists(),
        str(modsec_al) if modsec_al.exists() else "allowlist rule file not written yet",
        "Add an IP to Allowlist once to sync ModSecurity exclusions.",
        partial=bool(modsec_log),
    )

    # Firewall
    fw_ok = False
    fw_detail = "no firewalld/iptables activity detected"
    if _systemd_active("firewalld"):
        fw_ok = True
        fw_detail = "firewalld active"
    else:
        c, o, _ = run_cmd(["iptables", "-S"], timeout=5)
        if c == 0 and o and "INPUT" in o:
            fw_ok = True
            fw_detail = "iptables rules present"
        else:
            c2, o2, _ = run_cmd(["nft", "list", "ruleset"], timeout=5)
            if c2 == 0 and o2 and len(o2) > 40:
                fw_ok = True
                fw_detail = "nftables ruleset present"
    add(
        "firewall",
        "Host firewall",
        8,
        fw_ok,
        fw_detail,
        "Enable firewalld or ensure iptables/nftables filter policy is in place.",
    )

    # Distro awareness (#26)
    try:
        distro = _distro_info()
    except Exception:
        distro = {"family": "rhel", "name": "unknown", "pkg": "dnf"}
    add(
        "distro_detected",
        "OS distribution detected",
        2,
        True,
        f"{distro.get('name')} ({distro.get('family')}/{distro.get('pkg')})",
    )

    # SSH hardening (read-only)
    root_login = (_sshd_setting("PermitRootLogin") or "").lower()
    root_ok = root_login in {"no", "prohibit-password", "without-password", "forced-commands-only"}
    add(
        "ssh_root",
        "SSH root login hardened",
        8,
        root_ok,
        f"PermitRootLogin={root_login or 'default/unknown'}",
        "Set PermitRootLogin to prohibit-password or no in sshd_config.",
        partial=root_login not in {"yes"},
    )
    pass_auth = (_sshd_setting("PasswordAuthentication") or "").lower()
    pass_ok = pass_auth == "no"
    add(
        "ssh_password",
        "SSH password auth disabled",
        5,
        pass_ok,
        f"PasswordAuthentication={pass_auth or 'default/unknown'}",
        "Prefer key-only SSH: PasswordAuthentication no.",
        partial=pass_auth != "yes",
    )

    # Host extras (#14) — lightweight
    selinux_cfg = Path("/etc/selinux/config")
    if selinux_cfg.exists():
        stx = selinux_cfg.read_text(encoding="utf-8", errors="replace")
        enforcing = "SELINUX=enforcing" in stx.replace(" ", "")
        add(
            "selinux",
            "SELinux enforcing",
            4,
            enforcing,
            "enforcing" if enforcing else "not enforcing",
            "Set SELINUX=enforcing when compatible.",
        )
    else:
        aa = Path("/sys/module/apparmor")
        add(
            "selinux",
            "MAC framework present",
            4,
            True,
            "AppArmor/no SELinux config" if aa.exists() else "no SELinux config (check AppArmor)",
            partial=True,
        )
    auto_up = _systemd_active("dnf-automatic.timer") or _systemd_active("yum-cron.service") or Path("/etc/apt/apt.conf.d/20auto-upgrades").exists()
    add(
        "auto_updates",
        "Automatic security updates",
        4,
        auto_up,
        "timer/config present" if auto_up else "no auto-update timer detected",
        "Enable dnf-automatic, yum-cron, or unattended-upgrades.",
    )
    reboot_needed = Path("/var/run/reboot-required").exists()
    if which("needs-restarting"):
        c, _, _ = run_cmd(["needs-restarting", "-r"], timeout=8)
        reboot_needed = reboot_needed or (c == 1)
    add(
        "reboot_clean",
        "No reboot-required flag",
        3,
        not reboot_needed,
        "reboot required for updates" if reboot_needed else "no reboot flag",
        "Reboot after kernel/security updates.",
    )

    # Attack Inbox ops
    cron_ok = Path("/etc/cron.d/attack-inbox").exists()
    add(
        "ai_cron",
        "Attack Inbox cron worker",
        6,
        cron_ok,
        "/etc/cron.d/attack-inbox present" if cron_ok else "cron missing — digests/rollback/collect may stall",
        "Reinstall extension or recreate /etc/cron.d/attack-inbox (*/15 cron-tick).",
    )
    allow = []
    try:
        allow = [x for x in read_allowlist_items() if x not in {"127.0.0.1", "127.0.0.0/8", "::1", "127.0.0.1/8"}]
    except Exception:
        allow = []
    add(
        "ai_allowlist",
        "Admin allowlist seeded",
        5,
        len(allow) > 0,
        f"{len(allow)} non-loopback entries" if allow else "only loopback / empty — lockout risk for admins",
        "Allowlist your office/admin public IP.",
    )
    dig = _json_file("digests.json", {})
    wh = webhook_load()
    notify_ok = bool((isinstance(dig, dict) and dig.get("email_enabled") and dig.get("email_to")) or (wh.get("enabled") and wh.get("url")))
    add(
        "ai_notify",
        "Alert channel configured",
        4,
        notify_ok,
        "email digest and/or webhook enabled" if notify_ok else "no email digest / webhook enabled",
        "Enable Digests email or Webhooks for ban/critical alerts.",
    )

    # Recent activity / DB health
    db_ok = False
    db_detail = "no event database yet"
    try:
        conn = ensure_data()
        n = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        week = datetime.now(timezone.utc).timestamp() - 7 * 86400
        week_ts = datetime.fromtimestamp(week, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        n7 = conn.execute("SELECT COUNT(*) FROM events WHERE ts >= ?", (week_ts,)).fetchone()[0]
        conn.close()
        db_ok = n > 0
        db_detail = f"{n} events total, {n7} in last 7d"
    except Exception as exc:
        db_detail = str(exc)[:120]
    add(
        "ai_collect",
        "Event collection active",
        3,
        db_ok,
        db_detail,
        "Click Inbox → Refresh to collect from engines.",
        partial=DB_PATH.exists(),
    )

    # Package CVE / security errata (vendor updateinfo — not a pentest)
    cve = _package_cve_scan()
    hi = int(cve.get("critical") or 0) + int(cve.get("important") or 0)
    total_cve = int(cve.get("cve_count") or 0)
    if not cve.get("ok"):
        add(
            "pkg_cves",
            "Package CVE scan",
            10,
            False,
            cve.get("detail") or "updateinfo unavailable",
            "Ensure dnf/yum repos and updateinfo metadata work (dnf updateinfo list cves).",
            partial=True,
        )
    elif hi == 0 and total_cve == 0:
        add(
            "pkg_cves",
            "No outstanding package CVEs",
            10,
            True,
            cve.get("detail") or "clean",
        )
    elif hi == 0:
        add(
            "pkg_cves",
            "No critical/important package CVEs",
            10,
            True,
            cve.get("detail") or f"{total_cve} lower-severity CVE(s)",
        )
        if total_cve > 0:
            recs.append({
                "id": "pkg_cves_soft",
                "title": f"{total_cve} moderate/low package CVE(s)",
                "fix": "Run: dnf update --security",
                "weight": 6,
            })
    else:
        add(
            "pkg_cves",
            "Outstanding critical/important CVEs",
            10,
            False,
            cve.get("detail") or f"{hi} high-severity CVE(s)",
            "Apply security updates: dnf update --security  (then reboot if kernel updated).",
            partial=False,
        )
        top = [x["id"] for x in (cve.get("items") or []) if x.get("severity") in {"critical", "important"}][:5]
        if top:
            recs.append({
                "id": "pkg_cves",
                "title": f"Patch {hi} high-severity package CVE(s)",
                "fix": "dnf update --security — e.g. " + ", ".join(top),
                "weight": 10,
            })

    # Lockout clean?
    lock_ok = True
    lock_detail = "skipped"
    try:
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            lockout_check_cmd(_)
        lj = json.loads(buf.getvalue() or "{}")
        warns = lj.get("warnings") or []
        lock_ok = len(warns) == 0
        lock_detail = "no allowlisted IP currently banned" if lock_ok else f"{len(warns)} allowlisted IP(s) still banned"
        if not lock_ok:
            recs.append({"id": "lockout", "title": "Allowlisted IP still banned", "fix": "Unban/Allow those IPs from Inbox lockout banner.", "weight": 4})
    except Exception as exc:
        lock_ok = False
        lock_detail = str(exc)[:120]
    # manual add with weight 4
    checks.append({
        "id": "lockout_clean",
        "title": "No admin lockout conflict",
        "weight": 4,
        "ok": lock_ok,
        "partial": False,
        "score": 4 if lock_ok else 0,
        "detail": lock_detail,
        "fix": None if lock_ok else "Unban allowlisted admin IPs still blocked.",
    })

    earned = sum(c["score"] for c in checks)
    possible = sum(c["weight"] for c in checks) or 1
    score = int(round(100.0 * earned / possible))
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    # de-dupe recs by id, sort by weight desc
    seen = set()
    uniq = []
    for r in sorted(recs + [c for c in checks if not c["ok"] and c.get("fix")], key=lambda x: -int(x.get("weight") or 0)):
        rid = r.get("id")
        if rid in seen:
            continue
        seen.add(rid)
        uniq.append({"id": rid, "title": r.get("title"), "fix": r.get("fix"), "weight": r.get("weight")})
    uniq = uniq[:12]

    out = {
        "ok": True,
        "product": "Attack Inbox",
        "scan": "security_posture",
        "note": "Defensive posture + OS package CVE errata (dnf/yum updateinfo) — not a web/app penetration test.",
        "score": score,
        "grade": grade,
        "earned": earned,
        "possible": possible,
        "checks": checks,
        "recommendations": uniq,
        "cves": cve,
        "ts": utc_now(),
    }
    try:
        _save_json("posture_last.json", out)
    except Exception:
        pass
    print(json.dumps(out, indent=2))
    return 0


def _ver_norm(v: str) -> str:
    return re.sub(r"^[vV]", "", (v or "").strip())


def _ver_tuple(v: str) -> tuple:
    v = _ver_norm(v)
    parts = re.split(r"[^0-9]+", v)
    nums = []
    for p in parts:
        if p.isdigit():
            nums.append(int(p))
        if len(nums) >= 4:
            break
    return tuple(nums) if nums else (0,)


def _ver_lt(a: str, b: str) -> bool:
    return _ver_tuple(a) < _ver_tuple(b)


def _ver_le(a: str, b: str) -> bool:
    return _ver_tuple(a) <= _ver_tuple(b)


# Curated Critical/High rules for Site CVE Watch (MVP). Expandable.
# affected_below: version < fixed → vulnerable. optional min_affected.
SITE_CVE_RULES = [
    # WordPress core (examples of historically severe classes; thresholds keep current patched hosts clean)
    {"product": "wordpress", "cve": "CVE-2024-31210", "severity": "high", "affected_below": "6.5.0",
     "title": "WordPress core XSS (pre-6.5)", "fix": "Update WordPress core to 6.5+"},
    {"product": "wordpress", "cve": "CVE-2022-21661", "severity": "high", "affected_below": "5.8.3",
     "title": "WordPress WP_Query SQL injection class", "fix": "Update WordPress core immediately"},
    {"product": "wordpress", "cve": "CVE-2019-9787", "severity": "critical", "affected_below": "5.1.1",
     "title": "WordPress comments XSS / privilege issues", "fix": "Update WordPress core"},
    # Laravel
    {"product": "laravel", "cve": "CVE-2021-3129", "severity": "critical", "affected_below": "8.4.2",
     "title": "Laravel Ignition RCE (debug environments)", "fix": "Update laravel/framework; disable debug in production"},
    {"product": "laravel", "cve": "CVE-2024-52301", "severity": "high", "affected_below": "11.31.0",
     "title": "Laravel security advisory class (pre-11.31)", "fix": "Update laravel/framework via composer"},
    {"product": "laravel", "cve": "CVE-2025-27515", "severity": "high", "affected_below": "11.44.1",
     "title": "Laravel framework high severity (vendor advisory class)", "fix": "composer update laravel/framework"},
    # vBulletin
    {"product": "vbulletin", "cve": "CVE-2020-12720", "severity": "critical", "affected_below": "5.6.1",
     "title": "vBulletin SQL injection / RCE class", "fix": "Upgrade vBulletin to a patched 5.6.x+ release"},
    {"product": "vbulletin", "cve": "CVE-2019-17132", "severity": "critical", "affected_below": "5.5.4",
     "title": "vBulletin widgetConfig RCE", "fix": "Upgrade vBulletin urgently"},
    {"product": "vbulletin", "cve": "CVE-2023-25135", "severity": "critical", "affected_below": "5.6.9",
     "title": "vBulletin replaceAdTemplate RCE class", "fix": "Upgrade vBulletin to patched release"},
    # phpMyAdmin
    {"product": "phpmyadmin", "cve": "CVE-2023-25727", "severity": "high", "affected_below": "5.2.1",
     "title": "phpMyAdmin XSS / security issues pre-5.2.1", "fix": "Update phpMyAdmin to 5.2.1+"},
    {"product": "phpmyadmin", "cve": "CVE-2022-0813", "severity": "high", "affected_below": "5.1.3",
     "title": "phpMyAdmin two-factor auth related issue", "fix": "Update phpMyAdmin"},
    {"product": "phpmyadmin", "cve": "CVE-2020-10804", "severity": "critical", "affected_below": "4.9.5",
     "title": "phpMyAdmin SQL injection", "fix": "Update or remove public phpMyAdmin"},
]


def _read_text_limited(path: Path, limit: int = 200_000) -> str:
    try:
        data = path.read_bytes()[:limit]
        return data.decode("utf-8", errors="ignore")
    except Exception:
        return ""


def _plesk_docroots() -> list[dict]:
    sql = (
        "SELECT d.name, h.www_root FROM domains d "
        "JOIN hosting h ON h.dom_id=d.id "
        "WHERE h.www_root IS NOT NULL AND h.www_root<>''"
    )
    code, out, err = run_cmd(["plesk", "db", "-Ne", sql], timeout=30)
    rows = []
    if code == 0 and out.strip():
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) >= 2:
                name, root = parts[0].strip(), parts[1].strip()
                if name and root:
                    rows.append({"domain": name, "docroot": root})
        return rows
    # fallback: filesystem
    base = Path("/var/www/vhosts")
    if base.is_dir():
        for sub in sorted(base.iterdir()):
            if not sub.is_dir() or sub.name in {"system", "chroot", "default", ".skel"}:
                continue
            for cand in ("httpdocs", "public_html"):
                p = sub / cand
                if p.is_dir():
                    rows.append({"domain": sub.name, "docroot": str(p)})
                    break
    return rows


def _app_roots_for_docroot(docroot: Path) -> list[Path]:
    """Return candidate application roots (docroot and parents for /public apps)."""
    roots = []
    seen = set()
    for cand in [docroot, docroot.parent if docroot.name in {"public", "httpdocs", "public_html"} else None]:
        if cand is None:
            continue
        try:
            key = str(cand.resolve())
        except Exception:
            key = str(cand)
        if key in seen or not cand.is_dir():
            continue
        # stay under /var/www/vhosts
        if "/var/www/vhosts/" not in key and not key.startswith("/var/www/vhosts"):
            continue
        seen.add(key)
        roots.append(cand)
    if docroot.is_dir() and docroot not in roots:
        roots.insert(0, docroot)
    return roots


def _detect_wordpress(root: Path) -> dict | None:
    ver_file = root / "wp-includes" / "version.php"
    cfg = root / "wp-config.php"
    if not ver_file.is_file() and not cfg.is_file():
        return None
    version = "unknown"
    text = _read_text_limited(ver_file) if ver_file.is_file() else ""
    m = re.search(r"\$wp_version\s*=\s*'([^']+)'", text)
    if m:
        version = m.group(1)
    plugins = []
    plug_dir = root / "wp-content" / "plugins"
    if plug_dir.is_dir():
        try:
            for pdir in sorted(plug_dir.iterdir())[:80]:
                if not pdir.is_dir():
                    continue
                main = None
                for f in sorted(pdir.glob("*.php"))[:5]:
                    main = f
                    break
                if not main:
                    continue
                hdr = _read_text_limited(main, 8000)
                name_m = re.search(r"Plugin Name:\s*(.+)", hdr)
                ver_m = re.search(r"Version:\s*([0-9][0-9A-Za-z._-]*)", hdr)
                if name_m or ver_m:
                    plugins.append({
                        "slug": pdir.name,
                        "name": (name_m.group(1).strip() if name_m else pdir.name)[:80],
                        "version": (ver_m.group(1) if ver_m else "unknown"),
                    })
        except Exception:
            pass
    return {
        "app": "wordpress",
        "label": "WordPress",
        "version": version,
        "path": str(root),
        "extra": {"plugins": plugins[:40]},
    }


def _composer_pkg_version(lock_path: Path, name: str) -> str | None:
    try:
        data = json.loads(_read_text_limited(lock_path, 2_000_000) or "{}")
    except Exception:
        return None
    for pkg in data.get("packages") or []:
        if isinstance(pkg, dict) and pkg.get("name") == name:
            return _ver_norm(str(pkg.get("version") or ""))
    return None


def _detect_laravel(root: Path) -> dict | None:
    lock = root / "composer.lock"
    artisan = root / "artisan"
    if not lock.is_file() and not artisan.is_file():
        # sometimes docroot is /public
        return None
    version = "unknown"
    if lock.is_file():
        version = _composer_pkg_version(lock, "laravel/framework") or "unknown"
    if version == "unknown" and not artisan.is_file():
        # composer.lock without laravel — skip
        try:
            raw = _read_text_limited(lock, 50_000)
            if "laravel/framework" not in raw and not artisan.is_file():
                return None
        except Exception:
            return None
    if version == "unknown" and not artisan.is_file() and "laravel/framework" not in _read_text_limited(lock, 20_000):
        return None
    if version == "unknown" and artisan.is_file() and not lock.is_file():
        # artisan alone — still mark as laravel unknown version
        pass
    elif version == "unknown" and lock.is_file():
        if _composer_pkg_version(lock, "laravel/framework") is None and not artisan.is_file():
            return None
    if not artisan.is_file() and version == "unknown":
        return None
    if version == "unknown" and artisan.is_file() and lock.is_file():
        if _composer_pkg_version(lock, "laravel/framework") is None:
            # artisan without laravel/framework package — maybe not laravel
            cj = root / "composer.json"
            raw = _read_text_limited(cj, 50_000)
            if "laravel/framework" not in raw:
                return None
    return {
        "app": "laravel",
        "label": "Laravel",
        "version": version,
        "path": str(root),
        "extra": {},
    }


def _detect_vbulletin(root: Path) -> dict | None:
    # Classic markers
    candidates = [
        root / "includes" / "version.php",
        root / "core" / "includes" / "version.php",
        root / "vb" / "version.php",
    ]
    found = None
    for c in candidates:
        if c.is_file():
            found = c
            break
    # file presence heuristics
    markers = [
        root / "forumrunner",
        root / "vb",
        root / "includes" / "vbulletin.php",
        root / "admincp",
    ]
    looks = found is not None or any(m.exists() for m in markers)
    if not looks:
        # filename hint
        if not (root / "vbulletin.php").exists() and not (root / "upload" / "includes" / "version.php").exists():
            return None
        up = root / "upload" / "includes" / "version.php"
        if up.is_file():
            found = up
        elif not (root / "vbulletin.php").exists():
            return None
    version = "unknown"
    if found and found.is_file():
        text = _read_text_limited(found)
        for pat in (
            r"\$vbulletin[_-]?version\s*=\s*'([^']+)'",
            r"FILE_VERSION\s*,\s*'([^']+)'",
            r"define\(\s*'VB_VERSION'\s*,\s*'([^']+)'",
            r"version\s*=\s*'([0-9]+\.[0-9][^']*)'",
        ):
            m = re.search(pat, text, re.I)
            if m:
                version = m.group(1)
                break
    # require stronger signal if version unknown
    if version == "unknown" and found is None and not (root / "includes" / "vbulletin.php").exists() and not (root / "vbulletin.php").exists():
        return None
    return {
        "app": "vbulletin",
        "label": "vBulletin",
        "version": version,
        "path": str(root),
        "extra": {},
    }


def _detect_phpmyadmin(root: Path) -> dict | None:
    # Require strong phpMyAdmin markers (avoid Node package.json false positives)
    for nested_name in ("phpMyAdmin", "phpmyadmin", "pma"):
        nested = root / nested_name
        if nested.is_dir():
            hit = _detect_phpmyadmin(nested)
            if hit:
                return hit

    strong = [
        root / "libraries" / "classes" / "Version.php",
        root / "libraries" / "Config" / "Settings.php",
        root / "libraries" / "vendor_config.php",
        root / "phpmyadmin.css.php",
        root / "js" / "vendor" / "openlayers" / "OpenLayers.js",  # older pma
    ]
    # Classic layout: libraries/Config.php + url.php + index.php showing pma
    config_php = root / "libraries" / "Config.php"
    url_php = root / "url.php"
    themes = root / "themes"
    is_pma = any(p.exists() for p in strong) or (config_php.is_file() and (url_php.exists() or themes.is_dir()))
    if not is_pma:
        # last resort: index.php mentions phpMyAdmin + libraries/
        idx = root / "index.php"
        lib = root / "libraries"
        if idx.is_file() and lib.is_dir():
            head = _read_text_limited(idx, 4000)
            if "phpmyadmin" not in head.lower() and "phpMyAdmin" not in head:
                return None
        else:
            return None

    version = "unknown"
    version_files = [
        root / "libraries" / "classes" / "Version.php",
        root / "libraries" / "Config.php",
        root / "package.json",
    ]
    for f in version_files:
        if not f.is_file():
            continue
        text = _read_text_limited(f)
        # Prefer explicit VERSION constants over generic package.json "version"
        for pat in (
            r"VERSION\s*=\s*'([0-9]+\.[0-9][^']*)'",
            r"\$VERSION\s*=\s*'([0-9]+\.[0-9][^']*)'",
            r"define\(\s*'VERSION'\s*,\s*'([0-9]+\.[0-9][^']*)'",
        ):
            m = re.search(pat, text)
            if m:
                version = m.group(1)
                break
        if version != "unknown":
            break
        if f.name == "package.json" and '"name": "phpmyadmin"' in text.replace(" ", "").lower().replace("'", '"'):
            m = re.search(r'"version"\s*:\s*"([0-9]+\.[0-9][^"]*)"', text)
            if m:
                version = m.group(1)
                break
    return {
        "app": "phpmyadmin",
        "label": "phpMyAdmin",
        "version": version,
        "path": str(root),
        "extra": {},
    }


SENSITIVE_PATTERNS = [
    (".env", "Environment file may expose secrets"),
    (".env.backup", "Backup environment file"),
    (".git/config", "Git metadata exposed in web root"),
    (".git/HEAD", "Git HEAD exposed in web root"),
    (".svn/entries", "SVN metadata exposed"),
    (".DS_Store", "Folder metadata leak"),
    (".htpasswd", "HTTP password file"),
    ("adminer.php", "Adminer database manager"),
    ("debug.log", "Debug log in web root"),
    ("error_log", "Error log in web root"),
    ("backup.zip", "Backup archive in web root"),
    ("backup.sql", "SQL dump in web root"),
    ("dump.sql", "SQL dump in web root"),
    ("wp-config.php.bak", "WordPress config backup"),
    ("wp-config.php.save", "WordPress config backup"),
    ("wp-config.php.old", "WordPress config backup"),
    ("phpinfo.php", "phpinfo script in web root"),
    ("info.php", "Possible phpinfo script"),
    ("composer.json", "Composer metadata in web root (info leak)"),
    ("storage/logs/laravel.log", "Laravel log potentially web-accessible"),
    ("xmlrpc.php", "WordPress xmlrpc endpoint"),
]


def _http_probe_path(domain: str, rel: str, timeout: int = 6) -> dict:
    """
    Check whether a path under the domain is publicly downloadable.
    .env on disk is normal for Laravel; only web exposure is a finding.
    """
    rel = rel.lstrip("/")
    result = {
        "ok": False,
        "web_accessible": False,
        "status": None,
        "url": None,
        "detail": "probe skipped",
    }
    domain = (domain or "").strip().strip(".")
    if not domain or "/" in domain or " " in domain:
        return result
    try:
        import urllib.request
        import urllib.error
        import ssl
        ctx = ssl.create_default_context()
        # host panels often use self-signed / mismatched certs during checks
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        last = None
        for scheme in ("https", "http"):
            url = f"{scheme}://{domain}/{rel}"
            req = urllib.request.Request(
                url,
                method="GET",
                headers={"User-Agent": "AttackInbox-SiteCVE/1.0", "Accept": "*/*"},
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    status = int(getattr(resp, "status", None) or resp.getcode() or 0)
                    body = resp.read(4096)
                    last = {"status": status, "url": url, "body": body}
                    # Follow one redirect manually if library didn't
                    if status in (301, 302, 303, 307, 308):
                        continue
                    break
            except urllib.error.HTTPError as exc:
                status = int(exc.code or 0)
                body = b""
                try:
                    body = exc.read(4096) if exc.fp else b""
                except Exception:
                    body = b""
                last = {"status": status, "url": url, "body": body}
                if status in (301, 302, 303, 307, 308):
                    continue
                break
            except Exception as exc:
                last = {"status": None, "url": url, "body": b"", "error": str(exc)[:120]}
                continue
        if not last:
            result["detail"] = "unreachable"
            return result
        status = last.get("status")
        body = last.get("body") or b""
        text = body.decode("utf-8", errors="ignore")
        result["ok"] = True
        result["status"] = status
        result["url"] = last.get("url")
        # Accessible only if 2xx and body looks like the real file (not an HTML error page)
        looks_html = "<html" in text.lower()[:200] or "<!doctype" in text.lower()[:200]
        looks_env = (
            "APP_KEY=" in text
            or "DB_PASSWORD=" in text
            or "APP_ENV=" in text
            or (rel.endswith(".env") and "=" in text and not looks_html and len(text.strip()) > 0)
        )
        looks_git = rel.endswith(".git/config") and ("[core]" in text or "[remote" in text)
        looks_phpinfo = "phpinfo()" in text.lower() or "PHP Version" in text
        looks_backup = ("wp-config" in rel and "DB_NAME" in text) or (rel.endswith(".bak") and not looks_html)
        exposed = status is not None and 200 <= int(status) < 300 and not looks_html and (
            looks_env or looks_git or looks_phpinfo or looks_backup or (len(text.strip()) > 20 and not looks_html)
        )
        # For generic files, require 200 + non-HTML
        if status is not None and 200 <= int(status) < 300 and not looks_html and len(text.strip()) > 0:
            if rel.startswith(".env") or ".git/" in rel or "wp-config" in rel or "phpinfo" in rel or rel in {"info.php"}:
                exposed = looks_env or looks_git or looks_phpinfo or looks_backup
            elif rel == "composer.json":
                exposed = text.lstrip().startswith("{") and "require" in text
            else:
                exposed = True
        result["web_accessible"] = bool(exposed)
        if exposed:
            result["detail"] = f"HTTP {status} — content downloadable"
        elif status in (401, 403, 404, 500, 502, 503):
            result["detail"] = f"HTTP {status} — not publicly downloadable"
        else:
            result["detail"] = f"HTTP {status} — not treated as exposure"
        return result
    except Exception as exc:
        result["detail"] = str(exc)[:160]
        return result


def _scan_sensitive(docroot: Path, domain: str = "") -> list[dict]:
    findings = []
    for rel, why in SENSITIVE_PATTERNS:
        p = docroot / rel
        if not p.exists():
            continue
        # composer.json alone is weak — only flag if clearly in public docroot named public/httpdocs
        if rel == "composer.json" and docroot.name not in {"httpdocs", "public_html", "public"}:
            continue
        # .env / secrets on disk are normal for apps — only alert if web-accessible
        needs_web_proof = (
            rel.startswith(".env")
            or ".git/" in rel
            or "wp-config" in rel
            or rel in {"composer.json", "storage/logs/laravel.log"}
        )
        probe = {"web_accessible": False, "status": None, "url": None, "detail": "no probe"}
        if needs_web_proof and domain:
            probe = _http_probe_path(domain, rel)
        elif not needs_web_proof and domain:
            probe = _http_probe_path(domain, rel)

        if needs_web_proof:
            if not probe.get("web_accessible"):
                # Keep informational record only — do NOT raise High/Critical
                findings.append({
                    "type": "sensitive_file",
                    "path": str(p),
                    "title": f"Present on disk (not web-exposed): {rel}",
                    "detail": f"{why} · {probe.get('detail') or 'blocked or not downloadable'}",
                    "severity": "info",
                    "fix": "OK if kept unreadable by the web server (current check passed).",
                    "web_accessible": False,
                    "http_status": probe.get("status"),
                    "url": probe.get("url"),
                })
                continue
            findings.append({
                "type": "sensitive_file",
                "path": str(p),
                "title": f"Web-exposed sensitive file: {rel}",
                "detail": f"{why} · {probe.get('detail')}",
                "severity": "critical" if rel.startswith(".env") or ".git/" in rel else "high",
                "fix": f"Block or remove public access to {rel} immediately",
                "web_accessible": True,
                "http_status": probe.get("status"),
                "url": probe.get("url"),
            })
            continue

        # phpinfo etc.: flag high only if reachable
        if probe.get("web_accessible"):
            findings.append({
                "type": "sensitive_file",
                "path": str(p),
                "title": f"Web-exposed: {rel}",
                "detail": f"{why} · {probe.get('detail')}",
                "severity": "high",
                "fix": f"Remove or block web access to {rel}",
                "web_accessible": True,
                "http_status": probe.get("status"),
                "url": probe.get("url"),
            })
        else:
            findings.append({
                "type": "sensitive_file",
                "path": str(p),
                "title": f"Present on disk (not web-exposed): {rel}",
                "detail": f"{why} · {probe.get('detail')}",
                "severity": "info",
                "fix": "No public download detected.",
                "web_accessible": False,
                "http_status": probe.get("status"),
                "url": probe.get("url"),
            })
    return findings


# Intentionally empty: no CVE intel is pulled from the vendor/customer server.
# Live sources are OSV + wordpress.org (+ local embedded fallback rules).
SITE_CVE_FEED_URL = (os.environ.get("ATTACK_INBOX_SITE_CVE_FEED") or "").strip()
SITE_CVE_CACHE = "site_cve_rules_cache.json"
OSV_CACHE = "osv_query_cache.json"
WP_STABLE_CACHE = "wp_stable_check_cache.json"


def _http_json(url: str, payload=None, timeout: int = 20):
    import urllib.request
    import ssl
    ctx = ssl.create_default_context()
    data = None
    headers = {"User-Agent": "AttackInbox-CVE/1.0", "Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if payload is not None else "GET")
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        raw = resp.read().decode("utf-8", errors="ignore")
        return json.loads(raw or "{}")


def _cache_get(name: str, max_age_sec: int):
    path = DATA_DIR / name
    if not path.is_file():
        return None
    try:
        age = time.time() - path.stat().st_mtime
        if age > max_age_sec:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _cache_put(name: str, data) -> None:
    try:
        _save_json(name, data)
    except Exception:
        pass


def _fetch_remote_site_rules(force: bool = False) -> dict:
    """Optional external rules feed — disabled unless ATTACK_INBOX_SITE_CVE_FEED is set."""
    if not SITE_CVE_FEED_URL:
        return {
            "ok": True,
            "rules": [],
            "count": 0,
            "source": None,
            "disabled": True,
            "ts": utc_now(),
            "error": None,
            "note": "Remote feed disabled; using OSV + wordpress.org + embedded rules only",
        }
    if not force:
        cached = _cache_get(SITE_CVE_CACHE, 86400)
        if isinstance(cached, dict) and cached.get("rules") is not None:
            return cached
    out = {"ok": False, "rules": [], "source": SITE_CVE_FEED_URL, "ts": utc_now(), "error": None}
    try:
        data = _http_json(SITE_CVE_FEED_URL, timeout=15)
        rules = []
        if isinstance(data, dict):
            rules = data.get("rules") or data.get("cves") or []
        elif isinstance(data, list):
            rules = data
        if not isinstance(rules, list):
            rules = []
        # normalize
        norm = []
        for r in rules:
            if not isinstance(r, dict):
                continue
            if not r.get("product") or not (r.get("cve") or r.get("id")):
                continue
            norm.append({
                "product": str(r.get("product")).lower(),
                "cve": str(r.get("cve") or r.get("id")),
                "severity": str(r.get("severity") or "high").lower(),
                "affected_below": r.get("affected_below"),
                "min_affected": r.get("min_affected"),
                "title": r.get("title") or r.get("summary") or "",
                "fix": r.get("fix") or "Update the affected application",
            })
        out.update({"ok": True, "rules": norm, "count": len(norm), "error": None})
        _cache_put(SITE_CVE_CACHE, out)
        return out
    except Exception as exc:
        # stale cache fallback
        path = DATA_DIR / SITE_CVE_CACHE
        if path.is_file():
            try:
                stale = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(stale, dict):
                    stale["stale"] = True
                    stale["error"] = str(exc)[:160]
                    return stale
            except Exception:
                pass
        out["error"] = str(exc)[:160]
        _cache_put(SITE_CVE_CACHE, out)
        return out


def _load_site_cve_rules() -> list[dict]:
    rules = list(SITE_CVE_RULES)
    remote = _fetch_remote_site_rules(force=False)
    for r in remote.get("rules") or []:
        rules.append(r)
    # de-dupe by product+cve
    seen = set()
    uniq = []
    for r in rules:
        key = (str(r.get("product")), str(r.get("cve")))
        if key in seen:
            continue
        seen.add(key)
        uniq.append(r)
    return uniq


def _osv_severity(vuln: dict) -> str:
    # Prefer GitHub/OSV explicit severity labels
    db = vuln.get("database_specific") or {}
    sev = str(db.get("severity") or "").lower().strip()
    sev_map = {
        "critical": "critical",
        "high": "high",
        "moderate": "medium",
        "medium": "medium",
        "low": "low",
    }
    if sev in sev_map:
        return sev_map[sev]
    # Fall back to numeric CVSS if present as plain number
    best = 0.0
    for s in vuln.get("severity") or []:
        if not isinstance(s, dict):
            continue
        score = s.get("score")
        try:
            if isinstance(score, (int, float)):
                best = max(best, float(score))
            elif isinstance(score, str) and score.replace(".", "", 1).isdigit():
                best = max(best, float(score))
        except Exception:
            pass
    if best >= 9.0:
        return "critical"
    if best >= 7.0:
        return "high"
    if best >= 4.0:
        return "medium"
    if best > 0:
        return "low"
    return "medium"


def _osv_query(ecosystem: str, name: str, version: str) -> list[dict]:
    version = _ver_norm(version)
    if not version or version == "unknown":
        return []
    cache_key = f"{ecosystem}:{name}@{version}"
    blob = _cache_get(OSV_CACHE, 86400) or {"queries": {}, "ts": utc_now()}
    if not isinstance(blob, dict):
        blob = {"queries": {}}
    queries = blob.setdefault("queries", {})
    if cache_key in queries and isinstance(queries[cache_key], list):
        return queries[cache_key]
    hits = []
    try:
        data = _http_json(
            "https://api.osv.dev/v1/query",
            payload={"package": {"name": name, "ecosystem": ecosystem}, "version": version},
            timeout=20,
        )
        for vuln in data.get("vulns") or []:
            if not isinstance(vuln, dict):
                continue
            sev = _osv_severity(vuln)
            if sev not in {"critical", "high"}:
                continue
            aliases = [str(a) for a in (vuln.get("aliases") or [])]
            cve = next((a for a in aliases if a.upper().startswith("CVE-")), None) or str(vuln.get("id") or "")
            hits.append({
                "cve": cve,
                "severity": sev,
                "title": (vuln.get("summary") or vuln.get("id") or "")[:160],
                "fix": f"Update {name} to a non-affected release",
                "source": "osv",
                "nvd": f"https://nvd.nist.gov/vuln/detail/{cve}" if cve.upper().startswith("CVE-") else f"https://osv.dev/vulnerability/{vuln.get('id')}",
            })
    except Exception:
        hits = []
    queries[cache_key] = hits
    blob["ts"] = utc_now()
    # keep cache bounded
    if len(queries) > 500:
        blob["queries"] = dict(list(queries.items())[-400:])
    _cache_put(OSV_CACHE, blob)
    return hits


def _wordpress_stable_status(version: str) -> dict:
    """Use wordpress.org stable-check feed (auto-updated upstream)."""
    version = _ver_norm(version)
    out = {"status": None, "source": "wordpress.org/core/stable-check"}
    if not version or version == "unknown":
        return out
    data = _cache_get(WP_STABLE_CACHE, 86400)
    if not isinstance(data, dict) or not data.get("map"):
        try:
            raw = _http_json("https://api.wordpress.org/core/stable-check/1.0/", timeout=20)
            if not isinstance(raw, dict):
                raw = {}
            data = {"map": raw, "ts": utc_now()}
            _cache_put(WP_STABLE_CACHE, data)
        except Exception as exc:
            data = {"map": {}, "ts": utc_now(), "error": str(exc)[:120]}
            _cache_put(WP_STABLE_CACHE, data)
    st = (data.get("map") or {}).get(version)
    out["status"] = st  # latest | outdated | insecure
    return out


def _osv_for_product(product: str, version: str) -> list[dict]:
    product = (product or "").lower()
    mapping = {
        "laravel": ("Packagist", "laravel/framework"),
        "phpmyadmin": ("Packagist", "phpmyadmin/phpmyadmin"),
    }
    if product not in mapping:
        return []
    eco, name = mapping[product]
    return _osv_query(eco, name, version)


def _match_cves(product: str, version: str) -> list[dict]:
    if not version or version == "unknown":
        return []
    out = []
    # 1) embedded + remote feed rules
    for rule in _load_site_cve_rules():
        if rule.get("product") != product:
            continue
        below = rule.get("affected_below")
        if not below:
            continue
        min_a = rule.get("min_affected")
        if min_a and _ver_lt(version, str(min_a)):
            continue
        if _ver_lt(version, str(below)):
            sev = str(rule.get("severity") or "high").lower()
            if sev not in {"critical", "high"}:
                continue
            out.append({
                "cve": rule.get("cve"),
                "severity": sev,
                "title": rule.get("title"),
                "fix": rule.get("fix"),
                "affected_below": below,
                "source": rule.get("source") or "rules",
                "nvd": f"https://nvd.nist.gov/vuln/detail/{rule.get('cve')}",
            })
    # 2) live OSV (Packagist etc.) — auto, no plugin update
    for hit in _osv_for_product(product, version):
        out.append(hit)
    # 3) WordPress.org stable-check
    if product == "wordpress":
        st = _wordpress_stable_status(version)
        status = st.get("status")
        if status == "insecure":
            out.append({
                "cve": "WP-CORE-INSECURE",
                "severity": "critical",
                "title": f"WordPress {version} marked insecure by wordpress.org",
                "fix": "Update WordPress core to the latest secure release",
                "source": "wordpress.org",
                "nvd": "https://wordpress.org/download/releases/",
            })
        elif status == "outdated":
            out.append({
                "cve": "WP-CORE-OUTDATED",
                "severity": "high",
                "title": f"WordPress {version} is outdated (wordpress.org stable-check)",
                "fix": "Update WordPress core",
                "source": "wordpress.org",
                "nvd": "https://wordpress.org/download/releases/",
            })
    # de-dupe
    seen = set()
    uniq = []
    for h in out:
        key = (str(h.get("cve")), str(h.get("title")))
        if key in seen:
            continue
        seen.add(key)
        uniq.append(h)
    return uniq


def cve_db_refresh_cmd(args: argparse.Namespace) -> int:
    """Refresh Site CVE feeds + optional dnf metadata (no plugin reinstall needed)."""
    force = bool(getattr(args, "force", False))
    # bust caches when forced
    if force:
        for name in (SITE_CVE_CACHE, WP_STABLE_CACHE):
            try:
                (DATA_DIR / name).unlink(missing_ok=True)
            except Exception:
                pass
        # keep OSV cache unless force — still refresh feed/wp
    remote = _fetch_remote_site_rules(force=True)
    wp = {}
    try:
        (DATA_DIR / WP_STABLE_CACHE).unlink(missing_ok=True)
    except Exception:
        pass
    wp = _wordpress_stable_status("6.0")  # warms cache
    dnf_meta = {"ok": False}
    mgr = "dnf" if which("dnf") else ("yum" if which("yum") else None)
    if mgr:
        code, out, err = run_cmd([mgr, "makecache"], timeout=180)
        dnf_meta = {"ok": code == 0, "engine": mgr, "detail": (out or err)[:200]}
    result = {
        "ok": True,
        "product": "Attack Inbox",
        "action": "cve-db-refresh",
        "site_feed": {
            "disabled": True,
            "ok": True,
            "url": None,
            "rules": 0,
            "note": "No vendor/server feed; OSV + wordpress.org only",
        },
        "wordpress_stable_check": {"warmed": True, "sample_status": wp.get("status"), "source": wp.get("source")},
        "package_metadata": dnf_meta,
        "osv": {"enabled": True, "note": "Queried live per detected package version; cached 24h"},
        "ts": utc_now(),
    }
    try:
        _save_json("cve_db_refresh_last.json", result)
    except Exception:
        pass
    print(json.dumps(result, indent=2))
    return 0


def site_cve_scan_cmd(_: argparse.Namespace) -> int:
    """Local Site CVE Watch: detect apps on Plesk vhosts and match Critical/High CVEs."""
    domains = _plesk_docroots()
    sites = []
    findings = []
    detectors = (_detect_wordpress, _detect_laravel, _detect_vbulletin, _detect_phpmyadmin)

    for row in domains:
        domain = row["domain"]
        docroot = Path(row["docroot"])
        site = {
            "domain": domain,
            "docroot": str(docroot),
            "apps": [],
            "sensitive": [],
        }
        if not docroot.is_dir():
            site["error"] = "docroot missing"
            sites.append(site)
            continue

        # sensitive in web docroot — High/Critical only if HTTP(S) downloadable
        sens = _scan_sensitive(docroot, domain)
        site["sensitive"] = sens
        for s in sens:
            if s.get("severity") in {"critical", "high"}:
                findings.append({
                    "domain": domain,
                    "app": "sensitive",
                    "label": "Sensitive file",
                    "version": "-",
                    "cve": None,
                    "severity": s.get("severity"),
                    "title": s.get("title"),
                    "fix": s.get("fix"),
                    "path": s.get("path"),
                    "nvd": None,
                    "url": s.get("url"),
                    "http_status": s.get("http_status"),
                })

        seen_apps = set()
        for root in _app_roots_for_docroot(docroot):
            for det in detectors:
                try:
                    app = det(root)
                except Exception:
                    app = None
                if not app:
                    continue
                key = (app["app"], app.get("path"))
                if key in seen_apps:
                    continue
                seen_apps.add(key)
                site["apps"].append(app)
                for hit in _match_cves(app["app"], str(app.get("version") or "")):
                    findings.append({
                        "domain": domain,
                        "app": app["app"],
                        "label": app.get("label"),
                        "version": app.get("version"),
                        "cve": hit.get("cve"),
                        "severity": hit.get("severity"),
                        "title": hit.get("title"),
                        "fix": hit.get("fix"),
                        "path": app.get("path"),
                        "nvd": hit.get("nvd"),
                        "source": hit.get("source") or "auto",
                    })
        sites.append(site)

    # severity sort
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda x: (rank.get(str(x.get("severity")), 9), str(x.get("domain")), str(x.get("cve") or "")))

    crit = sum(1 for f in findings if f.get("severity") == "critical")
    high = sum(1 for f in findings if f.get("severity") == "high")
    apps_n = sum(len(s.get("apps") or []) for s in sites)

    feed_meta = _fetch_remote_site_rules(force=False)
    out = {
        "ok": True,
        "product": "Attack Inbox",
        "scan": "site_cve_watch",
        "note": "Local vhost inventory + auto CVE intel (OSV + wordpress.org). No feed from your server. Not a remote exploit pentest.",
        "cve_intel": {
            "osv": True,
            "wordpress_stable_check": True,
            "remote_feed": None,
            "remote_feed_disabled": True,
            "embedded_rules": True,
            "cache_ttl_hours": 24,
            "auto_refresh": "cron-tick → cve-db-refresh (OSV/WP/dnf only)",
        },
        "summary": {
            "domains": len(sites),
            "apps": apps_n,
            "findings": len(findings),
            "critical": crit,
            "high": high,
        },
        "findings": findings[:500],
        "sites": sites,
        "ts": utc_now(),
    }
    try:
        _save_json("site_cve_last.json", out)
    except Exception:
        pass
    print(json.dumps(out, indent=2))
    return 0



# Vendor attribution is permanent — Pro may not remove MK branding.
BRAND_LOCKED_PRODUCT = "Attack Inbox"
BRAND_LOCKED_VENDOR = "MK"
BRAND_LOCKED_URL = "https://addons.ar4bnet.com/product/attack-inbox"


def _locked_brand(cfg: dict | None = None) -> dict:
    """Always return MK-locked brand (ignores attempts to strip credit)."""
    raw = cfg if isinstance(cfg, dict) else {}
    # Optional display alias only — never replaces vendor credit
    alias = str(raw.get("display_name") or "").strip()[:80]
    return {
        "product": BRAND_LOCKED_PRODUCT,
        "vendor": BRAND_LOCKED_VENDOR,
        "badge": True,
        "locked": True,
        "display_name": alias,
        "url": BRAND_LOCKED_URL,
    }


def brand_save_cmd(args: argparse.Namespace) -> int:
    cfg = _json_file("brand.json", {})
    if not isinstance(cfg, dict):
        cfg = {}
    # Keep optional display alias if provided; vendor/product/badge stay locked
    alias = ""
    if getattr(args, "product", None):
        cand = str(args.product or "").strip()[:80]
        # Do not allow blanking to erase label; ignore vendor-replacement attempts
        if cand and cand.lower() not in {"mk", "none", "n/a", "-"}:
            # Store as display alias only when different from locked product
            if cand != BRAND_LOCKED_PRODUCT:
                alias = cand
    if not alias:
        alias = str(cfg.get("display_name") or "").strip()[:80]
    cfg = _locked_brand({"display_name": alias})
    _save_json("brand.json", cfg)
    print(json.dumps({"ok": True, "brand": cfg, "note": "vendor label locked to MK"}, indent=2))
    return 0


def brand_get_cmd(_: argparse.Namespace) -> int:
    cfg = _locked_brand(_json_file("brand.json", {}))
    # Persist lock so disk cannot keep a stripped brand.json
    try:
        _save_json("brand.json", cfg)
    except Exception:
        pass
    label = BRAND_LOCKED_PRODUCT
    if cfg.get("display_name"):
        label = f"{cfg['display_name']} · {BRAND_LOCKED_PRODUCT}"
    badge_html = (
        f'<a href="{BRAND_LOCKED_URL}" rel="noopener" '
        f'style="font:12px sans-serif;color:#0f766e;text-decoration:none">'
        f'Protected by {label} by {BRAND_LOCKED_VENDOR}</a>'
    )
    print(json.dumps({"ok": True, "brand": cfg, "badge_html": badge_html}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="attack-inbox-helper", description="Attack Inbox helper by MK")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_status = sub.add_parser("status", help="Show source availability")
    p_status.set_defaults(func=status_cmd)

    p_collect = sub.add_parser("collect", help="Collect events from all sources")
    p_collect.add_argument("--dry-run", action="store_true")
    p_collect.set_defaults(func=collect_cmd)

    p_list = sub.add_parser("list", help="List stored events")
    p_list.add_argument("--limit", type=int, default=50)
    p_list.set_defaults(func=list_cmd)

    p_unban = sub.add_parser("unban", help="Unban IP in Fail2ban + CrowdSec")
    p_unban.add_argument("--ip", required=True)
    p_unban.set_defaults(func=unban_cmd)

    p_wadd = sub.add_parser("whitelist-add", help="Add IP to local allowlist file")
    p_wadd.add_argument("--ip", required=True)
    p_wadd.add_argument("--days", type=int, default=0, help="Optional auto-rollback days")
    p_wadd.set_defaults(func=whitelist_add_cmd)

    p_wlist = sub.add_parser("whitelist-list", help="Show allowlist")
    p_wlist.set_defaults(func=whitelist_list_cmd)
    p_wseed = sub.add_parser("whitelist-seed", help="Seed allowlist from existing Fail2ban/CrowdSec")
    p_wseed.set_defaults(func=whitelist_seed_cmd)
    p_rules = sub.add_parser("rules-apply", help="Apply auto-response rules")
    p_rules.set_defaults(func=rules_apply_cmd)
    p_invest = sub.add_parser("investigate", help="Investigate IP")
    p_invest.add_argument("--ip", required=True)
    p_invest.add_argument("--limit", type=int, default=50)
    p_invest.add_argument("--geo", action="store_true")
    p_invest.set_defaults(func=investigate_cmd)
    p_geo = sub.add_parser("geo", help="Geo/ASN lookup")
    p_geo.add_argument("--ip", required=True)
    p_geo.set_defaults(func=geo_cmd)
    p_ver = sub.add_parser("verify", help="Verify IP still banned")
    p_ver.add_argument("--ip", required=True)
    p_ver.set_defaults(func=verify_ip_cmd)
    p_lock = sub.add_parser("lockout-check", help="Check allowlisted IPs for bans")
    p_lock.set_defaults(func=lockout_check_cmd)
    p_mute = sub.add_parser("mute-add", help="Mute IP temporarily")
    p_mute.add_argument("--ip", required=True)
    p_mute.add_argument("--hours", type=int, default=24)
    p_mute.add_argument("--reason", default="")
    p_mute.set_defaults(func=mute_add_cmd)
    p_mutel = sub.add_parser("mute-list", help="List mutes")
    p_mutel.set_defaults(func=mute_list_cmd)
    p_note = sub.add_parser("note-add", help="Add note for IP")
    p_note.add_argument("--ip", required=True)
    p_note.add_argument("--note", required=True)
    p_note.set_defaults(func=note_add_cmd)
    p_fp = sub.add_parser("false-positive", help="Mark FP + allowlist")
    p_fp.add_argument("--ip", required=True)
    p_fp.add_argument("--note", default="false positive")
    p_fp.set_defaults(func=false_positive_cmd)
    p_aud = sub.add_parser("audit-list", help="List audit log")
    p_aud.add_argument("--limit", type=int, default=100)
    p_aud.set_defaults(func=audit_list_cmd)
    p_dom = sub.add_parser("domains", help="ModSec per-domain stats")
    p_dom.add_argument("--limit", type=int, default=500)
    p_dom.set_defaults(func=domains_cmd)
    p_whs = sub.add_parser("webhook-save", help="Save webhook config")
    p_whs.add_argument("--url", default=None)
    p_whs.add_argument("--enabled", type=int, choices=[0,1], default=None)
    p_whs.add_argument("--channel", default=None)
    p_whs.add_argument("--token", default=None)
    p_whs.add_argument("--chat-id", default=None)
    p_whs.add_argument("--dedupe-seconds", default=None)
    p_whs.set_defaults(func=webhook_save_cmd)
    p_wht = sub.add_parser("webhook-test", help="Test webhook")
    p_wht.set_defaults(func=webhook_test_cmd)
    p_pack = sub.add_parser("policy-packs", help="List policy packs")
    p_pack.set_defaults(func=policy_packs_cmd)
    p_explain = sub.add_parser("explain", help="Why banned explainer")
    p_explain.add_argument("--ip", required=True)
    p_explain.set_defaults(func=explain_cmd)
    p_prev = sub.add_parser("preview", help="Ban action preview")
    p_prev.add_argument("--ip", required=True)
    p_prev.set_defaults(func=preview_cmd)
    p_for = sub.add_parser("forensic-pack", help="Clipboard forensic pack")
    p_for.add_argument("--ip", required=True)
    p_for.set_defaults(func=forensic_pack_cmd)
    p_story = sub.add_parser("storyline", help="Attack storyline")
    p_story.add_argument("--ip", required=True)
    p_story.add_argument("--limit", type=int, default=100)
    p_story.set_defaults(func=storyline_cmd)
    p_tri = sub.add_parser("triage-list", help="Smart triage list")
    p_tri.add_argument("--limit", type=int, default=100)
    p_tri.set_defaults(func=triage_list_cmd)
    p_sb = sub.add_parser("safe-browse", help="Safe browse window")
    p_sb.add_argument("--domain", required=True)
    p_sb.add_argument("--minutes", type=int, default=15)
    p_sb.set_defaults(func=safe_browse_cmd)
    p_sbl = sub.add_parser("safe-browse-list", help="List safe browse")
    p_sbl.set_defaults(func=safe_browse_list_cmd)
    p_wa = sub.add_parser("watch-add", help="Watch IP")
    p_wa.add_argument("--ip", required=True)
    p_wa.add_argument("--note", default="")
    p_wa.set_defaults(func=watch_add_cmd)
    p_wl = sub.add_parser("watch-list", help="List watched IPs")
    p_wl.set_defaults(func=watch_list_cmd)
    p_wr = sub.add_parser("watch-remove", help="Remove watched IP")
    p_wr.add_argument("--ip", required=True)
    p_wr.set_defaults(func=watch_remove_cmd)
    p_qh = sub.add_parser("quiet-hours", help="Quiet hours config")
    p_qh.add_argument("--enabled", type=int, choices=[0,1], default=None)
    p_qh.add_argument("--start", default=None)
    p_qh.add_argument("--end", default=None)
    p_qh.add_argument("--allow-critical", type=int, choices=[0,1], default=None)
    p_qh.set_defaults(func=quiet_hours_cmd)
    p_ab = sub.add_parser("abuse-report", help="Generate abuse report")
    p_ab.add_argument("--ip", required=True)
    p_ab.set_defaults(func=abuse_report_cmd)
    p_base = sub.add_parser("baselines", help="Behavior baselines")
    p_base.set_defaults(func=baselines_cmd)
    p_pb = sub.add_parser("playbooks", help="List playbooks")
    p_pb.set_defaults(func=playbooks_cmd)
    p_sla = sub.add_parser("sla", help="SLA metrics")
    p_sla.set_defaults(func=sla_cmd)
    p_rbl = sub.add_parser("rollback-list", help="Allowlist expiry list")
    p_rbl.set_defaults(func=rollback_list_cmd)
    p_rbr = sub.add_parser("rollback-run", help="Apply allowlist expiry rollback")
    p_rbr.set_defaults(func=rollback_run_cmd)
    p_bs = sub.add_parser("brand-save", help="White-label brand")
    p_bs.add_argument("--product", default=None)
    p_bs.add_argument("--vendor", default=None)
    p_bs.add_argument("--badge", type=int, choices=[0,1], default=None)
    p_bs.set_defaults(func=brand_save_cmd)
    p_bg = sub.add_parser("brand-get", help="Get brand + badge html")
    p_bg.set_defaults(func=brand_get_cmd)
    p_ppa = sub.add_parser("policy-pack-apply", help="Apply a policy pack for real")
    p_ppa.add_argument("--pack", required=True)
    p_ppa.set_defaults(func=policy_pack_apply_cmd)
    p_dig = sub.add_parser("digest-run", help="Send email digest if due")
    p_dig.add_argument("--force", action="store_true")
    p_dig.set_defaults(func=digest_run_cmd)
    p_cron = sub.add_parser("cron-tick", help="Periodic collect+rollback+digest")
    p_cron.set_defaults(func=cron_tick_cmd)
    p_pos = sub.add_parser("posture-scan", help="Security posture score 0-100")
    p_pos.set_defaults(func=posture_scan_cmd)
    p_bu = sub.add_parser("bulk-unban", help="Unban many IPs")
    p_bu.add_argument("--ips", required=True)
    p_bu.set_defaults(func=bulk_unban_cmd)
    p_ba = sub.add_parser("bulk-allow", help="Allowlist many IPs")
    p_ba.add_argument("--ips", required=True)
    p_ba.add_argument("--days", type=int, default=0)
    p_ba.set_defaults(func=bulk_allow_cmd)
    p_pr = sub.add_parser("playbook-run", help="Execute playbook actions")
    p_pr.add_argument("--id", required=True)
    p_pr.add_argument("--domain", default="")
    p_pr.add_argument("--ip", default="")
    p_pr.set_defaults(func=playbook_run_cmd)
    p_pi = sub.add_parser("peer-intel", help="Local multi-host/source IP intel")
    p_pi.add_argument("--limit", type=int, default=50)
    p_pi.set_defaults(func=peer_intel_cmd)
    p_fl = sub.add_parser("fleet-list", help="List fleet servers")
    p_fl.set_defaults(func=fleet_list_cmd)
    p_fa = sub.add_parser("fleet-add", help="Add fleet server")
    p_fa.add_argument("--name", required=True)
    p_fa.add_argument("--url", required=True)
    p_fa.add_argument("--token", default="")
    p_fa.set_defaults(func=fleet_add_cmd)
    p_fr = sub.add_parser("fleet-remove", help="Remove fleet server")
    p_fr.add_argument("--name", required=True)
    p_fr.set_defaults(func=fleet_remove_cmd)
    p_fp = sub.add_parser("fleet-poll", help="Poll fleet servers")
    p_fp.set_defaults(func=fleet_poll_cmd)
    p_ret = sub.add_parser("retention-run", help="Delete old events/audit")
    p_ret.add_argument("--days", type=int, default=90)
    p_ret.set_defaults(func=retention_run_cmd)
    p_scve = sub.add_parser("site-cve-scan", help="Site CVE Watch for Plesk vhosts")
    p_scve.set_defaults(func=site_cve_scan_cmd)
    p_cdb = sub.add_parser("cve-db-refresh", help="Refresh CVE feeds/metadata automatically")
    p_cdb.add_argument("--force", action="store_true")
    p_cdb.set_defaults(func=cve_db_refresh_cmd)

    p_health = sub.add_parser("health-check", help="Health / diagnostics")
    p_health.set_defaults(func=health_check_cmd)
    p_harden = sub.add_parser("harden-scan", help="Exposure/SSL/PHP/SSH/host harden scan")
    p_harden.add_argument("--limit", type=int, default=15)
    p_harden.set_defaults(func=harden_scan_cmd)
    p_fimb = sub.add_parser("fim-baseline", help="File integrity baseline")
    p_fimb.add_argument("--limit", type=int, default=10)
    p_fimb.set_defaults(func=fim_baseline_cmd)
    p_fim = sub.add_parser("fim-scan", help="File integrity scan")
    p_fim.set_defaults(func=fim_scan_cmd)
    p_pers = sub.add_parser("persist-scan", help="Persistence signals")
    p_pers.set_defaults(func=persist_scan_cmd)
    p_wpd = sub.add_parser("wp-deep-audit", help="WordPress deep audit")
    p_wpd.add_argument("--limit", type=int, default=15)
    p_wpd.set_defaults(func=wp_deep_audit_cmd)
    p_perm = sub.add_parser("perms-audit", help="World-writable / 777 audit")
    p_perm.add_argument("--limit", type=int, default=10)
    p_perm.add_argument("--fix", action="store_true")
    p_perm.set_defaults(func=perms_audit_cmd)
    p_login = sub.add_parser("login-audit", help="Panel/SSH login audit + geo")
    p_login.set_defaults(func=login_audit_cmd)
    p_ports = sub.add_parser("baseline-ports", help="Listening ports baseline/diff")
    p_ports.add_argument("--save", action="store_true")
    p_ports.set_defaults(func=baseline_ports_cmd)
    p_esc = sub.add_parser("ban-escalate", help="Progressive ban ladder")
    p_esc.add_argument("--ip", required=True)
    p_esc.set_defaults(func=ban_escalate_cmd)
    p_ua = sub.add_parser("under-attack", help="Under Attack mode")
    p_ua.add_argument("--minutes", type=int, default=60)
    p_ua.add_argument("--off", action="store_true")
    p_ua.set_defaults(func=under_attack_cmd)
    p_met = sub.add_parser("metrics", help="Prometheus metrics JSON")
    p_met.set_defaults(func=metrics_cmd)
    p_rep = sub.add_parser("report-monthly", help="Monthly markdown report")
    p_rep.add_argument("--domain", default="")
    p_rep.set_defaults(func=report_monthly_cmd)
    p_nch = sub.add_parser("notify-channels-save", help="Save notify channel settings")
    p_nch.add_argument("--channel", default="generic")
    p_nch.add_argument("--url", default=None)
    p_nch.add_argument("--enabled", type=int, default=None)
    p_nch.add_argument("--token", default=None)
    p_nch.add_argument("--chat-id", default=None)
    p_nch.add_argument("--dedupe-seconds", type=int, default=300)
    p_nch.set_defaults(func=notify_channels_save_cmd)


    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
