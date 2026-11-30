# Attack Inbox — Plesk Marketplace submission checklist

## Package
- File: `packaging/marketplace/attack-inbox-0.4.6-freemium.zip`
- Module id: `attack-inbox`
- Version: **0.4.6**
- Category: security
- OS: unix (AlmaLinux / Rocky / RHEL family with Plesk)
- Min Plesk: 18.0.60

## Freemium
- Free install works without a key
- Pro gated with `pm_License::hasAdditionalKey('attack-inbox')`
- No private license server
- Lab unlock tokens **not** included in ZIP

## Documentation attached
- `Attack-Inbox-Documentation.pdf` (user guide + freemium + admin notes)
- `FREEMIUM.md`, `USER_GUIDE.md`, `Attack-Inbox-Feature-Documentation.md`

## Permissions / privileged helper
- Uses Plesk `callSbin` + sudoers wrapper for Fail2ban/CrowdSec/ModSecurity actions
- Documented in `docs/SUDOERS.md`
- Cron: `/etc/cron.d/attack-inbox` every 15 minutes

## Test plan for reviewers
1. Install ZIP on clean Plesk Obsidian lab
2. Open Attack Inbox → Inbox → Refresh (collect)
3. Confirm Free: Score works; Site CVE shows Pro lock
4. Confirm Allowlist Free cap messaging
5. Attach KA test key → Site CVE + Digests unlock
6. Uninstall cleanly

## Contact
- Vendor: MK (Mohamed Elkaffas)
- Email: info@ar4bnet.com
- Website: https://addons.ar4bnet.com
- Product: https://addons.ar4bnet.com/product/attack-inbox
- ZIP mirror: https://addons.ar4bnet.com/downloads/attack-inbox.zip

## Email draft (to Plesk Extensions / Marketplace)

Subject: Extension submission — Attack Inbox 0.4.6 (Freemium Security) — Mohamed Elkaffas / MK

Body:

Hello Plesk Extensions team,

Please find attached Attack Inbox by MK (module id: attack-inbox), version 0.4.6, for Marketplace review.

Summary:
- Unifies Fail2ban, CrowdSec, and ModSecurity events in one admin inbox
- Freemium: Free install for day-to-day unban/allowlist + host Security Score; Pro unlocks Site CVE Watch, digests, webhooks, triage, ops, export, etc. via Plesk Key Administrator additional key (no private license server)
- Linux / Plesk Obsidian 18.0.60+

Attachments:
1) attack-inbox-0.4.6-freemium.zip
2) Attack-Inbox-Documentation.pdf

Email: info@ar4bnet.com
Product page: https://addons.ar4bnet.com/product/attack-inbox
Vendor site: https://addons.ar4bnet.com

Thank you,
Mohamed Elkaffas
MK
