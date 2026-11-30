# Attack Inbox by MK - Product & Feature Documentation

Version: 0.4.6
Module id: attack-inbox
Vendor: MK (Mohamed Elkaffas)
Email: info@ar4bnet.com
Website: https://addons.ar4bnet.com
Product: https://addons.ar4bnet.com/product/attack-inbox
Category: Security | Platform: Plesk Obsidian 18.0.60+ (Linux)
License: Freemium (Free install; Pro via Plesk Key Administrator additional key). No private license server.

## 1. Product summary
Attack Inbox unifies Fail2ban, CrowdSec, and ModSecurity events into one Plesk admin workspace for investigate, unban, allowlist, posture scoring, site hardening, CVE watch, automation, and notifications.

## 2. Freemium model
Free: Inbox, Score, Health, Harden overview, allowlist (max 10), 24h/100 events.
Pro: Site CVE, digests, webhooks, triage, Ops, export, API/metrics, full Harden, 90d/50k events, unlimited allowlist + ModSec sync.
Vendor brand "Attack Inbox by MK" is locked and cannot be removed by customers.
Marketplace package does not include lab unlock tokens.

## 3. Free features
### Unified Inbox
Collect Fail2ban/CrowdSec/ModSecurity events; filter/search; Unban/Allow (POST-only); bulk actions; lockout warnings; unban verification.

### Allowlist
Global allowlist to Fail2ban/CrowdSec; Free cap 10 with upgrade messaging.

### Security Score (0-100)
Fail2ban/SSH/recidive; CrowdSec + bouncer; ModSecurity audit; firewall; SSH hardening; cron/notify; package CVE errata; distro detection; SELinux/auto-updates/reboot signals.

### Health / Diagnostics
Helper and ai-helper presence; cron; DB size/last event; secret-free diagnostic bundle.

### Harden (Free)
Expanded exposure scan (.git, Adminer, dumps, xmlrpc); SSL/security headers; PHP hardening signals; FTP/SSH checks; persistence signals (cron/authorized_keys/auto_prepend).

### Investigate (basics)
Per-IP events, explain, preview, forensic pack. Geo/ASN and storyline require Pro.

### Settings
Source status; Free vs Pro matrix; locked MK brand + protected-by badge.

## 4. Pro features
### Site CVE Watch
Detect WordPress/Laravel apps on vhosts; Critical/High via OSV.dev + wordpress.org; sensitive files only escalate when HTTP-proven.

### Triage and intelligence
Smart triage queue; attack storyline; watched IPs; peer intel; baselines; abuse-report draft.

### Ops hub
Safe browse window; quiet hours; playbooks; SLA; allowlist rollback; retention cleanup; Under Attack mode (auto-revert); Ban escalation ladder.

### Harden (Pro)
File integrity baseline/scan; WordPress deep audit; permissions audit/fix; login audit + geo; port baseline drift; monthly Markdown security report.

### Notify and integrate
Email digests; webhooks (Generic/Slack/Discord/Telegram/Teams/PagerDuty) with dedupe; SSRF URL blocking; REST API + Prometheus metrics.

### Automation and fleet
Auto-response rules/policy packs; multi-server fleet poll; CSV export; audit log.

### Brand
Embeddable Protected-by badge; display-name optional; vendor MK credit locked.

## 5. Architecture (reviewer notes)
Privileged helper: sbin/ai-helper -> var/modules/attack-inbox/bin/attack-inbox-helper.py
Data dir: /usr/local/psa/var/modules/attack-inbox/data
Cron: /etc/cron.d/attack-inbox every 15 minutes
Install: copies helper, seeds defaults, installer IP from REMOTE_ADDR only
Uninstall: removes cron; keeps data
Locales: en-US, ar-EG (+ RTL)

## 6. Marketplace test plan
1. Install freemium ZIP on clean Plesk Obsidian Linux
2. Inbox -> Refresh
3. Confirm Free Score/Health; Site CVE Pro-locked
4. Confirm allowlist Free cap messaging
5. Attach KA test additional key for attack-inbox -> Pro unlocks
6. Uninstall cleanly (cron removed)

## 7. Contact
Mohamed Elkaffas (MK)
Email: info@ar4bnet.com
Website: https://addons.ar4bnet.com
Product: https://addons.ar4bnet.com/product/attack-inbox
ZIP: https://addons.ar4bnet.com/downloads/attack-inbox.zip
