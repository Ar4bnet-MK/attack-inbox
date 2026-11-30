<?php
/**
 * Attack Inbox by MK — free vs Pro limits.
 */
class Modules_AttackInbox_Plan
{
    public const FREE_HISTORY_HOURS = 24;
    public const FREE_EVENT_CAP = 100;
    public const FREE_ALLOWLIST_CAP = 10;

    public const PRO_HISTORY_DAYS = 90;
    public const PRO_EVENT_CAP = 50000;
    public const PRO_ALLOWLIST_CAP = 100000;

    public static function historyHours(): int
    {
        return Modules_AttackInbox_License::isPro()
            ? (self::PRO_HISTORY_DAYS * 24)
            : self::FREE_HISTORY_HOURS;
    }

    public static function eventCap(): int
    {
        return Modules_AttackInbox_License::isPro()
            ? self::PRO_EVENT_CAP
            : self::FREE_EVENT_CAP;
    }

    public static function allowlistCap(): int
    {
        return Modules_AttackInbox_License::isPro()
            ? self::PRO_ALLOWLIST_CAP
            : self::FREE_ALLOWLIST_CAP;
    }

    public static function features(): array
    {
        $pro = Modules_AttackInbox_License::isPro();
        return [
            ['id' => 'inbox', 'name' => 'Unified inbox + ModSec details', 'free' => 'Included', 'pro' => 'Included', 'unlocked' => true],
            ['id' => 'posture', 'name' => 'Security posture score', 'free' => 'Included', 'pro' => 'Included', 'unlocked' => true],
            ['id' => 'sitecve', 'name' => 'Site CVE Watch', 'free' => 'Locked', 'pro' => 'WP/Laravel/vBulletin/phpMyAdmin + sensitive files', 'unlocked' => $pro],
            ['id' => 'investigate', 'name' => 'Investigate IP', 'free' => 'Events + engine verify', 'pro' => '+ Geo/ASN', 'unlocked' => true],
            ['id' => 'explain', 'name' => 'Why-banned explainer', 'free' => 'Included', 'pro' => 'Included', 'unlocked' => true],
            ['id' => 'preview', 'name' => 'Ban action preview', 'free' => 'Included', 'pro' => 'Included', 'unlocked' => true],
            ['id' => 'forensic', 'name' => 'Clipboard forensic pack', 'free' => 'Included', 'pro' => 'Included', 'unlocked' => true],
            ['id' => 'lockout', 'name' => 'Lockout protection', 'free' => 'Warn if allowlisted IP banned', 'pro' => 'Included', 'unlocked' => true],
            ['id' => 'unban_diff', 'name' => 'Unban verification diff', 'free' => 'Fail2ban + CrowdSec check', 'pro' => 'Included', 'unlocked' => true],
            ['id' => 'history', 'name' => 'Longer history', 'free' => '24h / 100 events', 'pro' => '90 days / 50k', 'unlocked' => $pro],
            ['id' => 'geo', 'name' => 'Geo / ASN', 'free' => 'Locked', 'pro' => 'Country + ASN on investigate', 'unlocked' => $pro],
            ['id' => 'triage', 'name' => 'Smart triage', 'free' => 'Badge preview', 'pro' => 'Prioritized queue', 'unlocked' => $pro],
            ['id' => 'storyline', 'name' => 'Attack storyline', 'free' => 'Locked', 'pro' => 'Timeline per IP', 'unlocked' => $pro],
            ['id' => 'safe_browse', 'name' => 'Safe browse window', 'free' => 'Locked', 'pro' => 'Quiet ModSec host temporarily', 'unlocked' => $pro],
            ['id' => 'watch', 'name' => 'Watched IPs', 'free' => 'Locked', 'pro' => 'Watchlist + notes', 'unlocked' => $pro],
            ['id' => 'quiet', 'name' => 'Quiet hours', 'free' => 'Locked', 'pro' => 'Digest silence window', 'unlocked' => $pro],
            ['id' => 'abuse', 'name' => 'Abuse report draft', 'free' => 'Locked', 'pro' => 'mailto + body', 'unlocked' => $pro],
            ['id' => 'baselines', 'name' => 'Behavior baselines', 'free' => 'Locked', 'pro' => 'Spike detection', 'unlocked' => $pro],
            ['id' => 'playbooks', 'name' => 'Response playbooks', 'free' => 'Locked', 'pro' => 'Guided actions', 'unlocked' => $pro],
            ['id' => 'sla', 'name' => 'SLA metrics', 'free' => 'Locked', 'pro' => 'Time-to-action', 'unlocked' => $pro],
            ['id' => 'rollback', 'name' => 'Allowlist rollback', 'free' => 'Locked', 'pro' => 'Timed expiry', 'unlocked' => $pro],
            ['id' => 'health', 'name' => 'Health / diagnostics', 'free' => 'Included', 'pro' => 'Included', 'unlocked' => true],
            ['id' => 'harden', 'name' => 'Harden scan (SSL/PHP/exposure/host)', 'free' => 'Included', 'pro' => '+ FIM/WP/perms/login/ports/report', 'unlocked' => true],
            ['id' => 'notify_channels', 'name' => 'Notify channels', 'free' => 'Locked', 'pro' => 'Slack/Telegram/Teams/PagerDuty + dedupe', 'unlocked' => $pro],
            ['id' => 'metrics', 'name' => 'Metrics endpoint', 'free' => 'Locked', 'pro' => 'Prometheus/JSON API', 'unlocked' => $pro],
            ['id' => 'under_attack', 'name' => 'Under Attack mode', 'free' => 'Locked', 'pro' => 'Tighten + auto-revert', 'unlocked' => $pro],
            ['id' => 'ban_escalate', 'name' => 'Ban escalation ladder', 'free' => 'Locked', 'pro' => 'Hour→day→week→perm', 'unlocked' => $pro],
            ['id' => 'monthly_report', 'name' => 'Monthly security report', 'free' => 'Locked', 'pro' => 'Markdown report per domain', 'unlocked' => $pro],
            ['id' => 'whatsapp', 'name' => 'WhatsApp digests', 'free' => 'Locked', 'pro' => 'Coming later', 'unlocked' => false],
            ['id' => 'brand', 'name' => 'Brand badge (MK locked)', 'free' => 'Locked', 'pro' => 'Embed badge; vendor MK cannot be removed', 'unlocked' => $pro],
            ['id' => 'fp', 'name' => 'False-positive workflow', 'free' => 'Locked', 'pro' => 'FP + note + allowlist', 'unlocked' => $pro],
            ['id' => 'mutes', 'name' => 'Mute / snooze', 'free' => 'Locked', 'pro' => 'Temporary hide noisy IPs', 'unlocked' => $pro],
            ['id' => 'audit', 'name' => 'Audit log', 'free' => 'Locked', 'pro' => 'Action history', 'unlocked' => $pro],
            ['id' => 'webhooks', 'name' => 'Webhooks', 'free' => 'Locked', 'pro' => 'Slack/Discord/n8n POST', 'unlocked' => $pro],
            ['id' => 'domains', 'name' => 'Per-domain ModSec view', 'free' => 'Locked', 'pro' => 'Hits by host', 'unlocked' => $pro],
            ['id' => 'export', 'name' => 'Export CSV / API', 'free' => 'Locked', 'pro' => 'CSV + REST', 'unlocked' => $pro],
            ['id' => 'digests', 'name' => 'Email digests', 'free' => 'Locked', 'pro' => 'Scheduled email digests', 'unlocked' => $pro],
            ['id' => 'allowlist', 'name' => 'Unlimited allowlist + ModSec sync', 'free' => 'Up to 10 IPs (ModSec sync on add)', 'pro' => 'Unlimited + ModSec', 'unlocked' => $pro],
            ['id' => 'rules', 'name' => 'Auto-response + policy packs', 'free' => 'Locked', 'pro' => 'Rules + packs', 'unlocked' => $pro],
            ['id' => 'insights', 'name' => 'Charts / retention', 'free' => 'Basic search', 'pro' => 'Insights charts', 'unlocked' => $pro],
            ['id' => 'multiserver', 'name' => 'Multi-server fleet view', 'free' => 'Locked', 'pro' => 'API poll scaffold', 'unlocked' => $pro],
            ['id' => 'peer', 'name' => 'Peer intel (local)', 'free' => 'Locked', 'pro' => 'Multi-host/source IPs', 'unlocked' => $pro],
            ['id' => 'bulk', 'name' => 'Bulk unban / allow', 'free' => 'Included', 'pro' => 'Included', 'unlocked' => true],
            ['id' => 'playbook_run', 'name' => 'One-click playbooks', 'free' => 'Locked', 'pro' => 'Execute actions', 'unlocked' => $pro],
        ];
    }

    public static function applyHistoryWindow(array $events): array
    {
        $hours = self::historyHours();
        $cap = self::eventCap();
        $cutoff = time() - ($hours * 3600);
        $out = [];
        foreach ($events as $e) {
            if (!is_array($e)) {
                continue;
            }
            $ts = strtotime((string)($e['ts'] ?? '')) ?: 0;
            if ($ts && $ts < $cutoff) {
                continue;
            }
            $out[] = $e;
            if (count($out) >= $cap) {
                break;
            }
        }
        return $out;
    }
}
