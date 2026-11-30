<?php
/**
 * Attack Inbox by MK — pre-uninstall cleanup.
 * Removes cron + temporary runtime files. Keeps /data for reinstall.
 */
try {
    $cron = '/etc/cron.d/attack-inbox';
    if (is_file($cron)) {
        @unlink($cron);
    }
} catch (Exception $e) {
}

try {
    $log = '/var/log/attack-inbox-cron.log';
    if (is_file($log)) {
        @unlink($log);
    }
} catch (Exception $e) {
}
