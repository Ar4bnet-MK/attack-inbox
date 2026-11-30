<?php
/**
 * Attack Inbox by MK — privileged helper client (never throws to panel).
 */
class Modules_AttackInbox_Helper
{
    public static function run(array $args): array
    {
        try {
            $out = pm_ApiCli::callSbin('ai-helper', $args, pm_ApiCli::RESULT_STDOUT);
            $json = json_decode((string)$out, true);
            return [
                'ok' => true,
                'raw' => (string)$out,
                'json' => is_array($json) ? $json : null,
            ];
        } catch (Exception $e) {
            // callSbin is the only supported path in marketplace builds
            return [
                'ok' => false,
                'raw' => $e->getMessage(),
                'json' => null,
            ];
        }
    }

    public static function isValidIp(string $ip): bool
    {
        return (bool)filter_var($ip, FILTER_VALIDATE_IP);
    }

    /**
     * Filter events in PHP (source / status / free-text).
     */
    public static function filterEvents(array $events, string $source, string $status, string $q): array
    {
        $source = strtolower(trim($source));
        $status = strtolower(trim($status));
        $q = strtolower(trim($q));
        $out = [];
        foreach ($events as $e) {
            if (!is_array($e)) {
                continue;
            }
            if ($source !== '' && $source !== 'all') {
                if (strtolower((string)($e['source'] ?? '')) !== $source) {
                    continue;
                }
            }
            if ($status !== '' && $status !== 'all') {
                if (strtolower((string)($e['status'] ?? '')) !== $status) {
                    continue;
                }
            }
            if ($q !== '') {
                $hay = strtolower(
                    (string)($e['ip'] ?? '') . ' ' .
                    (string)($e['reason'] ?? '') . ' ' .
                    (string)($e['action'] ?? '') . ' ' .
                    (string)($e['source'] ?? '')
                );
                if (strpos($hay, $q) === false) {
                    continue;
                }
            }
            $out[] = $e;
        }
        return $out;
    }
}
