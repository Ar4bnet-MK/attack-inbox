# Attack Inbox — MVP plan

## Confirmed
- Name: Attack Inbox
- UI brand: MK
- Sources: Fail2ban + CrowdSec + ModSecurity
- Language: English
- Dev path: `/root/projects/attack-inbox` (not live Plesk install yet)

## Phases
1. Helper CLI collectors + SQLite
2. Plesk UI (Inbox / Detail / Allowlist / Settings)
3. Unban + whitelist actions via helper + sudoers
4. Freemium gates
5. Package + dogfood install on this Plesk
6. Marketplace assets

## Privilege model
- Extension PHP: unprivileged, calls helper
- `attack-inbox-helper`: limited sudo for fail2ban-client / cscli / allowlist files
