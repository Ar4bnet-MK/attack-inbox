# Attack Inbox sudoers (MK)

## Goal
Allow Plesk panel user `psaadm` to run **only**:
`/root/projects/attack-inbox/helper/attack-inbox-helper-sudo.sh`

That wrapper only accepts:
- `status`
- `collect` [`--dry-run`]
- `list` [`--limit N`]
- `unban --ip IP`
- `whitelist-add --ip IP`
- `whitelist-list`

IP validation is enforced again in Python (`ipaddress`).

## Install
```bash
cp -a /etc/sudoers.d /root/projects/attack-inbox/packaging/sudoers.d.backup-$(date +%Y%m%d) 2>/dev/null || true
install -m 440 /root/projects/attack-inbox/packaging/sudoers.attack-inbox /etc/sudoers.d/attack-inbox
visudo -cf /etc/sudoers.d/attack-inbox
```

## Test
```bash
sudo -u psaadm -n /usr/bin/sudo -n /root/projects/attack-inbox/helper/attack-inbox-helper-sudo.sh status
sudo -u psaadm -n /usr/bin/sudo -n /root/projects/attack-inbox/helper/attack-inbox-helper-sudo.sh list --limit 5
```

## Security notes
- No shell metacharacters passed through wrapper
- No arbitrary fail2ban/cscli args from panel
- Do **not** give psaadm NOPASSWD ALL
