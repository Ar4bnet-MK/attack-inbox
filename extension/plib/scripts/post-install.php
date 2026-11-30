<?php
/**
 * Attack Inbox by MK — post-install.
 * Installs helper into var/bin, seeds safe defaults, allowlists installer IP (REMOTE_ADDR only).
 */
try {
    $var = pm_Context::getVarDir();
    @mkdir($var . '/data', 0700, true);
    @chmod($var . '/data', 0700);

    // Privileged helper runs only from admin/sbin (root-owned). Do not copy to var/bin.
    $legacyHelper = $var . '/bin/attack-inbox-helper.py';
    if (is_file($legacyHelper)) {
        @unlink($legacyHelper);
    }

    // Detect installer IP — REMOTE_ADDR only (never trust X-Forwarded-For / X-Real-IP)
    $installerIp = null;
    if (!empty($_SERVER['REMOTE_ADDR'])) {
        $cand = trim((string)$_SERVER['REMOTE_ADDR']);
        if (filter_var($cand, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            $installerIp = $cand;
        }
    }

    if (class_exists('Modules_AttackInbox_Rules')) {
        Modules_AttackInbox_Rules::seedDefaults($installerIp);
    } else {
        // Autoload may not be ready; write builtins directly
        $file = $var . '/data/rules.json';
        if (!is_file($file)) {
            $now = gmdate('c');
            $rules = [
                [
                    'id' => 'builtin_loopback_v4',
                    'cidr' => '127.0.0.0/8',
                    'action' => 'allowlist',
                    'source' => 'any',
                    'enabled' => true,
                    'builtin' => true,
                    'label' => 'Localhost IPv4',
                    'created_at' => $now,
                ],
                [
                    'id' => 'builtin_loopback_v6',
                    'cidr' => '::1',
                    'action' => 'allowlist',
                    'source' => 'any',
                    'enabled' => true,
                    'builtin' => true,
                    'label' => 'Localhost IPv6',
                    'created_at' => $now,
                ],
            ];
            if ($installerIp) {
                $rules[] = [
                    'id' => 'installer_' . md5($installerIp),
                    'cidr' => $installerIp,
                    'action' => 'allowlist',
                    'source' => 'any',
                    'enabled' => true,
                    'label' => 'Installing administrator',
                    'created_at' => $now,
                ];
            }
            @file_put_contents($file, json_encode($rules, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        }
    }

    // Best-effort: seed allowlist engines + add installer IP globally
    try {
        @pm_ApiCli::callSbin('ai-helper', ['whitelist-seed'], pm_ApiCli::RESULT_STDOUT);
    } catch (Exception $e) {
    }
    if ($installerIp) {
        try {
            @pm_ApiCli::callSbin('ai-helper', ['whitelist-add', '--ip', $installerIp], pm_ApiCli::RESULT_STDOUT);
        } catch (Exception $e) {
        }
    }
} catch (Exception $e) {
    // never break installation
}

// Best-effort cron for collect / rollback / email digest
try {
    $cron = '/etc/cron.d/attack-inbox';
    @file_put_contents($cron,
        "# Attack Inbox by MK\n*/15 * * * * root /usr/local/psa/admin/sbin/modules/attack-inbox/ai-helper cron-tick >> /var/log/attack-inbox-cron.log 2>&1\n"
    );
    @chmod($cron, 0644);
} catch (Exception $e) {
}
