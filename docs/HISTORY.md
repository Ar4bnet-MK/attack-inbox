# Attack Inbox — History

Release notes for the Plesk extension (module id: `attack-inbox`).

---

## 0.4.6 — 2026-11-30

Security hardening & stability update (audit remediation).

- Privileged helper runs only from root-owned `admin/sbin` (no `var/bin` copy)
- Outbound HTTPS-only URL validation with redirects disabled
- API: Bearer auth preferred, token file `0600`, rate limit, no full token echo
- ModSecurity collector: incremental offset reads; X-Real-IP only behind proxy hops
- Data dir / SQLite / allowlist permissions tightened (`0700` / `0600`)
- Perms-fix skips symlinks; ban-escalate refuses allowlisted/loopback targets
- Geo IP lookup switched to HTTPS (`ipapi.co`)

---

## 0.4.5 — 2026-11-30

Marketplace-ready freemium release with signed lab unlock (vendor-only) and AR4BNET Addons branding.

- Freemium ZIP for Marketplace / public download
- Pro unlock via Plesk Key Administrator additional key
- Signed RSA lab unlock for vendor testing only (private key never shipped)
- Brand URLs and docs pointed to https://addons.ar4bnet.com
- Contact: info@ar4bnet.com
- Public docs site: guide, history, roadmap + PDF mirror

---

## 0.4.4 — 2026-11-30

Marketplace review hardening and freemium polish.

- Review-report fixes (A1–A14 class hardening)
- Freemium gates clarified across Score / Site CVE / Ops
- Packaging and submission materials refreshed

---

## 0.4.3 — 2026-11-30

Marketplace freemium pack.

- Site CVE Watch (Pro) + OSV / wordpress.org intel (no vendor CVE feed)
- Sensitive-file web probe (no false High for blocked `.env`)
- Package CVE signals in Security Score + cron refresh
- UX: Tools hub, investigate two-column layout, score gauge
- Documentation PDF and submission pack

---

## 0.4.2 — 2026-11-29

- Bulk actions, playbooks, watch alerts
- Peer intel, fleet poll, retention cleanup
- Host posture / Security Score foundations

---

## 0.4.1 / 0.4.0

- Digests and webhooks with cron-tick
- Free explain / preview / forensic pack
- Pro triage and Ops stack beginnings
- Unified Fail2ban + CrowdSec + ModSecurity inbox

---

## Earlier

- Initial inbox collect / unban / allowlist workflows
- Privileged helper (`ai-helper`) and install seeding
- en-US / ar-EG locales
