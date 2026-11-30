<?php
/**
 * Attack Inbox — default auto-response rules + helpers.
 */
class Modules_AttackInbox_Rules
{
    public static function rulesFile(): string
    {
        return pm_Context::getVarDir() . '/data/rules.json';
    }

    /**
     * Safe defaults for every fresh install (never vendor personal IPs).
     */
    public static function builtinDefaults(): array
    {
        $now = gmdate('c');
        return [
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
    }

    public static function load(): array
    {
        $file = self::rulesFile();
        if (!is_file($file)) {
            return [];
        }
        $j = json_decode((string)@file_get_contents($file), true);
        return is_array($j) ? $j : [];
    }

    public static function save(array $rules): bool
    {
        $dir = dirname(self::rulesFile());
        if (!is_dir($dir)) {
            @mkdir($dir, 0755, true);
        }
        return false !== @file_put_contents(
            self::rulesFile(),
            json_encode(array_values($rules), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)
        );
    }

    public static function upsert(array $rule): array
    {
        $rules = self::load();
        $cidr = (string)($rule['cidr'] ?? '');
        foreach ($rules as $i => $r) {
            if (($r['cidr'] ?? '') === $cidr && ($r['action'] ?? '') === ($rule['action'] ?? 'allowlist')) {
                $rules[$i] = array_merge($r, $rule);
                self::save($rules);
                return $rules;
            }
        }
        $rules[] = $rule;
        self::save($rules);
        return $rules;
    }

    /**
     * Seed defaults on install. Optionally add installing admin IP.
     */
    public static function seedDefaults(?string $installerIp = null): array
    {
        $rules = self::load();
        $have = [];
        foreach ($rules as $r) {
            $have[(string)($r['cidr'] ?? '')] = true;
        }
        foreach (self::builtinDefaults() as $d) {
            if (empty($have[$d['cidr']])) {
                $rules[] = $d;
                $have[$d['cidr']] = true;
            }
        }
        if ($installerIp && filter_var($installerIp, FILTER_VALIDATE_IP)) {
            if (empty($have[$installerIp])) {
                $rules[] = [
                    'id' => 'installer_' . md5($installerIp),
                    'cidr' => $installerIp,
                    'action' => 'allowlist',
                    'source' => 'any',
                    'enabled' => true,
                    'builtin' => false,
                    'label' => 'Installing administrator',
                    'created_at' => gmdate('c'),
                ];
            }
        }
        self::save($rules);
        return $rules;
    }
}
