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
    """#9 File permissions audit (world-writable / 777)."""
    domains = _plesk_docroots()
    limit = max(1, min(20, int(getattr(args, "limit", 10) or 10)))
    bad = []
    for row in domains[:limit]:
        docroot = Path(row["docroot"])
        if not docroot.is_dir():
            continue
        # shallow walk
        try:
            for p in list(docroot.rglob("*"))[:4000]:
                try:
                    mode = p.stat().st_mode & 0o777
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
                if p.is_dir():
                    os.chmod(p, 0o755)
                else:
                    os.chmod(p, 0o644)
                fixed.append(str(p))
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


def ban_escalate_cmd(args: argparse.Namespace) -> int:
    """#16 Progressive ban ladder for an IP (hour→day→week→perm)."""
    try:
        ip = validate_ip(getattr(args, "ip", "") or "")
    except Exception:
        ip = ""
    if not ip:
        print(json.dumps({"ok": False, "error": "ip required"}))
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
