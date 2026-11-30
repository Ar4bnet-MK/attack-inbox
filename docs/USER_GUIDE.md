# Attack Inbox — User Guide

**Version 0.4.6** · Plesk Obsidian · AlmaLinux / Rocky / RHEL  
**Vendor:** MK · https://addons.ar4bnet.com  
**Email:** info@ar4bnet.com  
**Category:** Security

---

## 1. What it does

Attack Inbox shows bans and blocks from **Fail2ban**, **CrowdSec**, and **ModSecurity** in one Plesk admin screen. You can **Unban** or **Allowlist** IPs without SSH.

- **Free:** day-to-day incident handling + host Security Score
- **Pro:** Site CVE Watch, automation, digests, webhooks, deeper investigation tools

---

## 2. Requirements

- Plesk Obsidian **18.0.60+** (Linux)
- Admin access
- At least one of: Fail2ban, CrowdSec, ModSecurity (extension still installs if some are missing)
- Outbound HTTPS for Pro Site CVE intel (OSV.dev, wordpress.org) and for package metadata (dnf)

---

## 3. Install

1. Extensions → My Extensions → **Add Extension** (or Marketplace listing)
2. Upload / install `attack-inbox` ZIP
3. Open **Attack Inbox** from the Extensions menu
4. Click **Refresh** on Inbox to collect first events

Post-install creates cron (`*/15` → `cron-tick`) and seeds a safe localhost allowlist.

CLI (recommended when UI upload is unavailable):

```bash
plesk bin extension --install /path/to/attack-inbox-0.4.6-freemium.zip
# or upgrade
plesk bin extension --upgrade /path/to/attack-inbox-0.4.6-freemium.zip
```

Download: [attack-inbox.zip](/downloads/attack-inbox.zip)

---

## 4. Free walkthrough

### Inbox
- Filter by source / status / search
- Row menu: Unban, Allow (Investigate is the primary link)
- Select rows → Bulk unban / Bulk allow (allowlist Free cap = 10)
- Lockout banner if an allowlisted IP is still banned

### Allowlist
- Add IP/CIDR globally → Fail2ban + CrowdSec (+ ModSecurity sync)
- Free capped at 10 non-loopback entries

### Score
- Host defensive posture **0–100**
- Package CVE list from `dnf updateinfo` (OS errata — not a web pentest)
- Clickable recommendations

### Health / Harden
- Helper diagnostics, cron status, DB size
- Exposure scan, SSL/headers, PHP signals, persistence checks (Free overview)

### Investigate
- Two-column case page: evidence and actions
- Free: events, engine verify, explain, preview, forensic pack
- Pro adds: Geo/ASN, storyline, abuse mailto

### Tools / Settings
- Tools hub lists all modules; Pro items show a Pro badge
- Settings: sources health, plan, feature matrix, locked MK brand

---

## 5. Pro features

Unlock via **Plesk → Tools & Settings → License Information → Retrieve Keys** after purchasing the Attack Inbox Pro additional key.

### Site CVE Watch
- Scans local Plesk vhosts for WordPress, Laravel, vBulletin, phpMyAdmin
- Matches Critical/High using OSV.dev and wordpress.org
- Sensitive paths (e.g. `.env`) alert only if publicly downloadable over HTTP(S)

### Automation & notify
- Email digests, webhooks (Slack/Discord/Telegram/Teams/PagerDuty and generic)
- Auto-response rules and policy packs
- Watch list, mute/snooze, false-positive workflow

### Ops
- Safe browse, quiet hours, playbooks, SLA
- Under Attack mode (auto-revert), ban escalation
- Allowlist expiry rollback, baselines, peer intel, fleet poll

### Harden (Pro)
- File integrity baseline/scan, WordPress deep audit
- Permissions audit/fix, login audit + geo, monthly report

---

## 6. Licensing (freemium)

| Mode | How |
|------|-----|
| Free | Default after install |
| Pro | Plesk Key Administrator additional key for module `attack-inbox` |
| Pro (direct) | Contact vendor for purchase / partner licensing: info@ar4bnet.com |

There is **no** MK private license server. The same freemium ZIP is used for Free and Pro — there is no separate “premium ZIP”. Lab unlock tokens are vendor-only and are **not** included in the public ZIP.

### How customers get Pro
1. **Via Plesk purchase** — buy Attack Inbox Pro, then **Tools & Settings → License Information → Retrieve Keys**.
2. **Direct contact** — email **info@ar4bnet.com** for sales, partners, or custom licensing.

Product: https://addons.ar4bnet.com/product/attack-inbox  
Email: info@ar4bnet.com

---

## 7. Privacy & network

- Event data stays on the server (SQLite under the module var directory)
- Optional outbound calls:
  - Pro Site CVE: `api.osv.dev`, `api.wordpress.org`
  - Package Score: distribution mirrors via `dnf`
  - Webhooks: only if configured by the administrator
- No CVE rule feed is loaded from the vendor website

---

## 8. Support

- Docs (this site): https://addons.ar4bnet.com/docs/attack-inbox
- PDF: https://addons.ar4bnet.com/downloads/Attack-Inbox-Documentation.pdf
- Product: https://addons.ar4bnet.com/product/attack-inbox
- GitHub: https://github.com/Ar4bnet-MK/attack-inbox
- Email: info@ar4bnet.com
- Vendor: MK

---

## 9. Disclaimer

Security Score and Site CVE Watch are **defensive configuration / inventory tools**. They are **not** a penetration test, exploit framework, or guarantee of absence of vulnerabilities.
