# Attack Inbox by MK — Product Brain

> Living map of everything built. Paths: live Plesk module + `/root/projects/attack-inbox`.
> Version focus: **0.4.3** (Marketplace freemium) · Host: addons.ar4bnet.com
> License: Plesk Key Administrator freemium (`pm_License`) — Pro locked without subscription
> Public ZIP: https://addons.ar4bnet.com/downloads/attack-inbox.zip · Docs PDF: https://addons.ar4bnet.com/downloads/Attack-Inbox-Documentation.pdf
> Canvas: `attack-inbox-brain.canvas.tsx`
> Marketplace pack: `/root/projects/attack-inbox/packaging/marketplace/`

---

## 1. One-sentence brain

**Attack Inbox** unifies Fail2ban + CrowdSec + ModSecurity into one Plesk admin inbox with unban/allowlist actions; Free = see & act + host Score; Pro = Site CVE Watch, automate, analyze, export, notify (subscription via Plesk KA).

---

## 2. System map

```
                         ┌──────────────────────────────────────┐
                         │  Plesk Panel (admin)                 │
                         │  Inbox · Allowlist · Triage · Score  │
                         │  Tools hub · Settings                │
                         └──────────────────┬───────────────────┘
                                            │ PHP + callSbin
                                            ▼
                         ┌──────────────────────────────────────┐
                         │  ai-helper (Python)                  │
                         │  collect · whitelist · digests · …   │
                         │  posture-scan · site-cve-scan · …    │
                         └───────┬──────────────┬───────────────┘
                                 │              │
              ┌──────────────────┼──────────────┼──────────────────┐
              ▼                  ▼              ▼                  ▼
        Fail2ban            CrowdSec       ModSecurity        Cron worker
        ignoreip/unban      whitelist      audit parse        */15 cron-tick
        plesk ip_ban        decisions      allowlist .conf    collect+rollback
                                                              +email+cve-db-refresh
                                                              +retention
```

### CVE intel (external only — no vendor feed server)

| Layer | Source |
|-------|--------|
| OS packages (Score) | AlmaLinux/dnf `updateinfo` |
| Laravel / phpMyAdmin | OSV.dev (Packagist) |
| WordPress core | wordpress.org stable-check |
| vBulletin (fallback) | Embedded rules inside helper (updated with extension releases) |

### Key paths

| Role | Path |
|------|------|
| Controllers | `/usr/local/psa/admin/plib/modules/attack-inbox/controllers/` |
| Library | `.../library/` (Helper, License, Plan, Rules, Ui) |
| Views | `.../views/scripts/` (+ `partials/chrome.phtml`, `nav.phtml`) |
| Assets | `/usr/local/psa/admin/htdocs/modules/attack-inbox/` |
| Data | `/usr/local/psa/var/modules/attack-inbox/data/` |
| Helper | `.../var/modules/attack-inbox/bin/attack-inbox-helper.py` |
| Cron | `/etc/cron.d/attack-inbox` → `cron-tick` |
| Project | `/root/projects/attack-inbox/` |
| Brain | `/root/BRAIN-attack-inbox.md` (+ `docs/BRAIN.md`) |
| Canvas | `~/.cursor/projects/afs/canvases/attack-inbox-brain.canvas.tsx` |
| Marketplace | `packaging/marketplace/` |

---

## 3. Feature brain (Free vs Pro) — 0.4.3

### Free — “see & act” (+ host score)

| ID | Feature | Status |
|----|---------|--------|
| inbox | Unified inbox + filters + ModSec details + ⋯ overflow + bulk-on-select | Live |
| investigate | Two-column case page (evidence \| actions) | Live |
| explain / preview / forensic | Included | Live |
| lockout / unban_diff | Included | Live |
| allowlist_limited | Cap 10 · F2B + CS + ModSec sync | Live |
| posture | Security Score gauge 0–100 + package CVE (dnf) | Live |
| history_free | 24h / 100 events | Live |
| bulk | Bulk unban / allow (cap respected) | Live |
| tools_hub | Tools page (Pro cards visible, locked) | Live |

### Pro — subscription required (KA additional key)

| ID | Feature | Status |
|----|---------|--------|
| sitecve | **Site CVE Watch** — WP/Laravel/vBulletin/phpMyAdmin + HTTP-probed sensitive files | Live |
| sitecve_intel | Auto CVE from **OSV.dev** + **wordpress.org** (no vendor feed) | Live |
| history_pro | 90d / 50k | Live |
| geo / storyline / abuse | Investigate deepen + ISP abuse mailto | Live |
| triage / watch / mutes / fp | Queues & workflows | Live |
| digests / webhooks | Email digests + live webhooks | Live |
| rules / packs | Auto-response + policy packs | Live |
| domains / insights / export / audit | Analyze & export | Live |
| ops | Safe browse, playbooks, SLA, rollback, baselines, peer intel | Live |
| fleet | Multi-server API poll scaffold | Live |
| brand | White-label + badge | Live |

### Backlog

Telegram / WhatsApp digests · Deeper multi-server aggregation · Broader CMS detectors (XenForo, Magento…) · Host Audit deep pack

---

## 4. Screen map (nav 0.4.3)

```
Primary: Inbox · Allowlist · Triage(Pro) · Score · Tools · Settings
Tools hub → Insights, Domains, Fleet, Site CVE, Rules, Watch, Ops, Mutes,
            Digests, Webhooks, Export, Audit
Investigate = case page from Inbox row (Investigate link + ⋯ for Unban/Allow)
```

UX: shared chrome partial · fixed-position overflow menus · Score gauge · Tools hub cards

---

## 5. Helper CLI brain

```
Core:       status collect list unban whitelist-* rules-apply
Intel:      investigate geo verify lockout-check domains explain preview
            forensic-pack storyline triage-list abuse-report baselines
Ops:        safe-browse* watch-* quiet-hours playbooks playbook-run sla
            rollback-* brand-* bulk-unban bulk-allow peer-intel fleet-*
Notify:     webhook-* digest-run
Packs:      policy-packs policy-pack-apply
Score:      posture-scan
Site CVE:   site-cve-scan cve-db-refresh [--force]
Worker:     cron-tick  (= collect + rollback + digest + retention + cve-db-refresh)
```

---

## 6. Licensing brain (Marketplace freemium)

- **Install:** anyone can install Free from Marketplace ZIP
- **Pro unlock:** Plesk KA additional key → `pm_License::hasAdditionalKey('attack-inbox')`
- **No private license server**
- **Vendor demo only:** `data/pro.unlock` (never shipped in Marketplace ZIP)
- Buy / product page: `https://addons.ar4bnet.com/product/attack-inbox`
- Locked Pro screens show upgrade CTA; Free never locks the panel itself

---

## 7. Marketplace deliverables (ready to email Plesk)

| Artifact | Path / URL |
|----------|------------|
| Freemium ZIP | `packaging/marketplace/attack-inbox-0.4.3-freemium.zip` |
| Documentation PDF | `packaging/marketplace/Attack-Inbox-Documentation.pdf` |
| Email draft | `packaging/marketplace/EMAIL-TO-PLESK.txt` |
| Submission notes | `packaging/marketplace/MARKETPLACE_SUBMISSION.md` |
| User guide MD | `docs/USER_GUIDE.md` / marketplace copy |
| Freemium model MD | `docs/FREEMIUM.md` |
| Public ZIP | https://addons.ar4bnet.com/downloads/attack-inbox.zip |
| Public docs PDF | https://addons.ar4bnet.com/downloads/Attack-Inbox-Documentation.pdf |

ZIP contains **no** `pro.unlock`, no live DB, no secrets.

---

## 8. Security / UX notes

- Allowlist global: Fail2ban + CrowdSec + ModSec + Plesk trusted
- Site sensitive files: **High/Critical only if HTTP(S) downloadable**
- Score package CVE via dnf; Site CVE via OSV/WP.org
- UX: shared chrome, ⋯ menus (fixed position), Score gauge, Tools hub
- Public ZIP strips DB / allowlist / unlock / tokens

---

## 9. Decision defaults

1. Free never locks the panel; Pro stays visible but gated.
2. Prefer `callSbin`; never throw to Plesk UI.
3. Marketplace = Plesk certification path + KA freemium SKU.
4. No Telegram/WhatsApp until built; email digests only.
5. No CVE feed hosted on vendor web server.

---

## 10. Release log

### 0.4.3 (2026-11-30) — Marketplace freemium pack
- Site CVE Watch (Pro) + OSV/wordpress.org auto intel (no vendor feed)
- Sensitive-file web probe (no false High for blocked `.env`)
- Package CVE in Score + cve-db-refresh in cron
- UX quick wins: chrome, ⋯, investigate 2-col, score gauge, Tools hub
- Docs PDF (regenerated clean layout) + marketplace submission pack
- Version meta **0.4.3**

### 0.4.2 (2026-11-29)
- Bulk, playbooks, watch alerts, peer intel, fleet, retention, posture score

### 0.4.1 / 0.4.0
- Digests/webhooks/cron · Free explain/preview/forensic · Pro triage/ops stack
