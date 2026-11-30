<?php
/**
 * Attack Inbox by MK — freemium license gate.
 *
 * Production: Plesk Key Administrator additional key (module id: attack-inbox).
 *
 * Lab-only unlock (vendor): a *signed* token file — empty/touch files do NOT work.
 *   /usr/local/psa/var/modules/attack-inbox/data/pro.unlock
 * Mint with secrets/mint-lab-unlock.php (private key never shipped in the ZIP).
 */
class Modules_AttackInbox_License
{
    public const MODULE_ID = 'attack-inbox';
    public const BUY_URL = 'https://addons.ar4bnet.com/product/attack-inbox';

    /** RSA public key — verifies lab unlock tokens. Private key is NOT in this package. */
    private const LAB_UNLOCK_PUBLIC_PEM = <<<'PEM'
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEApsqaHxwIhadBLJhCGyEF
z+X7U/R36jz/FFhZ6BgNU9mjCScC88qaa4e514o7rDS7vQy+RGTzgUFgZ1UjsUMf
uI4wFbXYBaktzyewjVtnjUolsLCwCrsjFjnSvA5qfnJrToplX0pkn3oLWPotSfRR
XF5rLHNtDCXxXHU3Y8wvvikVp57J82zzuaPH1rW/DmGsmAbR8eA7gdFV8NFuwmjB
vmCqcocfAo2Ex9cw2Jfm94SvtTtTfY1gril1e+FYKSPQXyhI6WmBTMfQkjix9pey
fxqx/Xl/NhIoQ0g30i46o+PQWTLxvGplx8mdg8zYC/40362ZtBqktZ8y7GegLLYw
xwIDAQAB
-----END PUBLIC KEY-----
PEM;

    public static function isPro(): bool
    {
        try {
            if (class_exists('pm_License') && method_exists('pm_License', 'hasAdditionalKey')) {
                if (pm_License::hasAdditionalKey(self::MODULE_ID)) {
                    return true;
                }
            }
            if (class_exists('pm_License') && method_exists('pm_License', 'getAdditionalKey')) {
                $key = pm_License::getAdditionalKey(self::MODULE_ID);
                if ($key) {
                    return true;
                }
            }
        } catch (Exception $e) {
            // never break panel
        }

        return self::labUnlockValid();
    }

    public static function planLabel(): string
    {
        return self::isPro() ? 'Pro' : 'Free';
    }

    public static function requireProMessage(): string
    {
        return 'This functionality is available only in Attack Inbox Pro. '
            . 'Plesk attaches the license key via Key Administrator (Retrieve Keys). '
            . 'Buy / learn more: ' . self::BUY_URL;
    }

    /**
     * Server fingerprint bound into the signed lab token.
     */
    public static function serverFingerprint(): string
    {
        // Bound to this machine only (hostname + /etc/machine-id). Keep in sync with secrets/mint-lab-unlock.php.
        $parts = [(string)gethostname()];
        if (is_readable('/etc/machine-id')) {
            $parts[] = trim((string)@file_get_contents('/etc/machine-id'));
        }
        $raw = implode('|', array_filter($parts));
        return hash('sha256', $raw !== '' ? $raw : 'attack-inbox-unknown-host');
    }

    private static function labPublicPem(): string
    {
        $candidates = [
            __DIR__ . '/../resources/lab-unlock-public.pem',
            '/usr/local/psa/admin/plib/modules/attack-inbox/resources/lab-unlock-public.pem',
        ];
        foreach ($candidates as $p) {
            if (is_readable($p)) {
                $pem = trim((string)file_get_contents($p));
                if (strpos($pem, 'BEGIN PUBLIC KEY') !== false) {
                    return $pem;
                }
            }
        }
        return self::LAB_UNLOCK_PUBLIC_PEM;
    }

    /**
     * Valid lab unlock file format (single line):
     *   AI1.<base64url(payload-json)>.<base64url(rsa-sha256-signature)>
     * payload host-bound:
     *   {"v":1,"mid":"attack-inbox","fp":"<fingerprint>","exp":<unix>}
     * payload time-limited review trial (vendor-issued only):
     *   {"v":1,"mid":"attack-inbox","fp":"*","trial":true,"exp":<unix>}
     */
    private static function labUnlockValid(): bool
    {
        try {
            if (!class_exists('pm_Context')) {
                return false;
            }
            $unlock = pm_Context::getVarDir() . '/data/pro.unlock';
            if (!is_file($unlock) || !is_readable($unlock)) {
                return false;
            }
            $token = trim((string)file_get_contents($unlock));
            if ($token === '' || strpos($token, 'AI1.') !== 0) {
                return false; // empty / touch / old unlock rejected
            }
            $parts = explode('.', $token);
            if (count($parts) !== 3 || $parts[0] !== 'AI1') {
                return false;
            }
            $payloadJson = self::b64urlDecode($parts[1]);
            $sig = self::b64urlDecode($parts[2]);
            if ($payloadJson === null || $sig === null || $payloadJson === '' || $sig === '') {
                return false;
            }
            $data = json_decode($payloadJson, true);
            if (!is_array($data)) {
                return false;
            }
            if ((int)($data['v'] ?? 0) !== 1) {
                return false;
            }
            if (($data['mid'] ?? '') !== self::MODULE_ID) {
                return false;
            }
            $exp = (int)($data['exp'] ?? 0);
            if ($exp <= 0 || time() > $exp) {
                return false; // trial/lab tokens must expire
            }

            $fp = (string)($data['fp'] ?? '');
            $isTrial = !empty($data['trial']) && $fp === '*';
            if (!$isTrial) {
                if ($fp === '' || !hash_equals(self::serverFingerprint(), $fp)) {
                    return false;
                }
            }

            $pub = openssl_pkey_get_public(self::labPublicPem());
            if ($pub === false) {
                return false;
            }
            $ok = openssl_verify($payloadJson, $sig, $pub, OPENSSL_ALGO_SHA256);
            return $ok === 1;
        } catch (Exception $e) {
            return false;
        }
    }

    private static function b64urlDecode(string $s): ?string
    {
        $b64 = strtr($s, '-_', '+/');
        $pad = strlen($b64) % 4;
        if ($pad) {
            $b64 .= str_repeat('=', 4 - $pad);
        }
        $out = base64_decode($b64, true);
        return ($out === false) ? null : $out;
    }
}
