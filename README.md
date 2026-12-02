# Attack Inbox by MK

Freemium **Plesk Obsidian** extension that unifies **Fail2ban**, **CrowdSec**, and **ModSecurity** into one admin inbox — with safe unban, allowlist, host Security Score, Harden checks, and Pro automation (Site CVE Watch, digests, webhooks, Ops).

**Version:** 0.4.6  
**Vendor:** MK (Mohamed Elkaffas)  
**Email:** info@ar4bnet.com  
**Website:** https://addons.ar4bnet.com  
**Docs:** https://addons.ar4bnet.com/docs/attack-inbox  
**Product:** https://addons.ar4bnet.com/product/attack-inbox

[![Release](https://img.shields.io/github/v/release/Ar4bnet-MK/attack-inbox?style=flat-square)](https://github.com/Ar4bnet-MK/attack-inbox/releases)
[![License](https://img.shields.io/badge/license-Proprietary-blue?style=flat-square)](LICENSE)
[![Owner](https://img.shields.io/badge/owner-Ar4bnet--MK_only-0f766e?style=flat-square)](https://github.com/Ar4bnet-MK)
[![Website](https://img.shields.io/badge/addons-ar4bnet.com-111827?style=flat-square)](https://addons.ar4bnet.com/product/attack-inbox)

## Screenshots

### Inbox — unified Fail2ban · CrowdSec · ModSecurity events
![Attack Inbox — Inbox](docs/assets/inbox.png)

### Investigate — IP case (part 1 of 3)
Why banned · Geo/ASN · actions
![Attack Inbox — Investigate 1](docs/assets/investigate-1.png)

### Investigate — IP case (part 2 of 3)
Attack storyline · recent events · forensic pack
![Attack Inbox — Investigate 2](docs/assets/investigate-2.png)

### Investigate — IP case (part 3 of 3)
Abuse report · mailto ISP · copy evidence
![Attack Inbox — Investigate 3](docs/assets/investigate-3.png)

### Security Score — host posture + CVE errata
![Attack Inbox — Security Score](docs/assets/score.png)

### Tools — Detect · Defend · Notify & export
![Attack Inbox — Tools](docs/assets/tools.png)

### Settings — sources and Pro license
![Attack Inbox — Settings](docs/assets/settings.png)

---

## Install (Free / freemium ZIP)

### Option A — from website
```bash
curl -L -o attack-inbox.zip https://addons.ar4bnet.com/downloads/attack-inbox.zip
plesk bin extension --install ./attack-inbox.zip
```

### Option B — from this GitHub repo
```bash
git clone https://github.com/Ar4bnet-MK/attack-inbox.git
cd attack-inbox
bash packaging/build-zip.sh
plesk bin extension --install ./packaging/attack-inbox-0.4.6.zip
```

### Upgrade
```bash
plesk bin extension --upgrade ./attack-inbox.zip
# or after rebuild:
plesk bin extension --upgrade ./packaging/attack-inbox-0.4.6.zip
```

After install, open **Attack Inbox** in Plesk → **Inbox → Refresh**.

**Requirements:** Plesk Obsidian 18.0.60+ (Linux), admin access, and at least one of Fail2ban / CrowdSec / ModSecurity.

---

## Premium (Pro) — how to unlock

The same ZIP is used for Free and Pro. Pro is **not** a separate download.

### 1) Purchase via Plesk (recommended)
1. Buy **Attack Inbox Pro** (Plesk additional key for module id `attack-inbox`).
2. In Plesk go to: **Tools & Settings → License Information → Retrieve Keys**.
3. Reload Attack Inbox — plan shows **Pro**.

There is **no** private license server. Plesk Key Administrator attaches the key to your server.

### 2) Direct contact (sales / partners / custom deals)
If you prefer to buy or license directly from the vendor:

- **Email:** info@ar4bnet.com  
- **Product page:** https://addons.ar4bnet.com/product/attack-inbox  
- **Website:** https://addons.ar4bnet.com  

We will arrange Pro activation (Plesk KA key / partner licensing). Do **not** expect a public “premium ZIP” or unlock file for customers.

> Lab/review unlock files are vendor-only and are never published in this repository.

---

## Freemium summary

| Plan | Includes | Unlock |
|------|----------|--------|
| **Free** | Inbox, unban/allowlist (cap), Score, Health, Harden overview | Default after install |
| **Pro** | Site CVE Watch, digests, webhooks, triage, Ops, export, longer history, … | Plesk KA key — or contact us |

Full guide: https://addons.ar4bnet.com/docs/attack-inbox/guide  
History: https://addons.ar4bnet.com/docs/attack-inbox/history  
Roadmap: https://addons.ar4bnet.com/docs/attack-inbox/roadmap

---

## Build ZIP only
```bash
bash packaging/build-zip.sh
# output: packaging/attack-inbox-0.4.6.zip
```

## Layout
```
attack-inbox/
  extension/   # Plesk package (meta.xml, plib, htdocs, sbin)
  helper/      # Privileged helper source
  docs/        # Guides and notes
  packaging/   # build-zip.sh and marketplace materials
```

## License
Proprietary — MK. Marketplace distribution via Plesk Extensions Catalog.  
Contact: info@ar4bnet.com
