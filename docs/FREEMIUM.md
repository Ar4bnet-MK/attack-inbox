# Attack Inbox — Freemium model (Marketplace)

## Install
Anyone can install the extension from the Plesk Extension Catalog / provided ZIP.
After install, the product runs in **Free** mode immediately.

## Free (no subscription)
- Unified Inbox (Fail2ban + CrowdSec + ModSecurity)
- Investigate IP (case layout), Unban, Allowlist (up to **10** entries)
- Why-banned, ban preview, forensic pack, lockout warnings
- Security Score (host posture 0–100) including **OS package CVE** via dnf
- Tools hub (navigation); Pro tools show a lock / upgrade CTA
- History: last **24 hours** / **100** events

## Pro (subscription required)
Unlocked when Plesk Key Administrator attaches an additional key for module id `attack-inbox`
(`pm_License::hasAdditionalKey('attack-inbox')`).

Includes:
- **Site CVE Watch** (WordPress, Laravel, vBulletin, phpMyAdmin + web-probed sensitive files)
- Auto CVE intel from **OSV.dev** and **wordpress.org** (cached; refreshed by cron)
- Smart triage, Watch, Ops, Digests (email), Webhooks, Rules/Packs
- Domains, Insights, Export/API, Audit, Mutes, Fleet, Branding
- Longer history (90 days / 50k), Geo/ASN, Abuse ISP mailto, Storyline

## What is NOT required for Free users
- No credit card at install time
- No phone-home license server operated by MK
- Pro screens remain visible but gated with upgrade messaging

## Vendor testing only
File `VAR/data/pro.unlock` can unlock Pro on a lab host. **Never ship this file** in Marketplace ZIPs.
