<?php
/**
 * Attack Inbox Pro — REST JSON API (token auth).
 * Prefer: Authorization: Bearer <token>
 * Legacy (deprecated): ?token=…
 */
class ApiController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    private function rateLimited(string $key, int $maxPerMinute = 60): bool
    {
        $dir = pm_Context::getVarDir() . '/data';
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        $file = $dir . '/api.ratelimit.json';
        $now = time();
        $bucket = (int)floor($now / 60);
        $data = ['bucket' => $bucket, 'counts' => []];
        if (is_file($file)) {
            $raw = @file_get_contents($file);
            $parsed = json_decode((string)$raw, true);
            if (is_array($parsed) && (int)($parsed['bucket'] ?? -1) === $bucket) {
                $data = $parsed;
            }
        }
        if (!isset($data['counts']) || !is_array($data['counts'])) {
            $data['counts'] = [];
        }
        $count = (int)($data['counts'][$key] ?? 0) + 1;
        $data['counts'][$key] = $count;
        $tmp = $file . '.tmp';
        @file_put_contents($tmp, json_encode($data));
        @chmod($tmp, 0600);
        @rename($tmp, $file);
        return $count > $maxPerMinute;
    }

    private function ensureTokenFile(string $tokenFile): string
    {
        if (is_file($tokenFile)) {
            $token = trim((string)@file_get_contents($tokenFile));
            if ($token !== '') {
                @chmod($tokenFile, 0600);
                return $token;
            }
        }
        $token = bin2hex(random_bytes(24));
        $tmp = $tokenFile . '.tmp';
        if (@file_put_contents($tmp, $token) === false) {
            throw new RuntimeException('token_write_failed');
        }
        @chmod($tmp, 0600);
        if (!@rename($tmp, $tokenFile)) {
            @unlink($tmp);
            throw new RuntimeException('token_write_failed');
        }
        @chmod($tokenFile, 0600);
        return $token;
    }

    private function bearerToken(): string
    {
        $hdr = '';
        if (!empty($_SERVER['HTTP_AUTHORIZATION'])) {
            $hdr = (string)$_SERVER['HTTP_AUTHORIZATION'];
        } elseif (!empty($_SERVER['REDIRECT_HTTP_AUTHORIZATION'])) {
            $hdr = (string)$_SERVER['REDIRECT_HTTP_AUTHORIZATION'];
        } elseif (function_exists('apache_request_headers')) {
            $headers = apache_request_headers();
            foreach ($headers ?: [] as $k => $v) {
                if (strcasecmp((string)$k, 'Authorization') === 0) {
                    $hdr = (string)$v;
                    break;
                }
            }
        }
        if (preg_match('/^\s*Bearer\s+(\S+)\s*$/i', $hdr, $m)) {
            return trim($m[1]);
        }
        // Deprecated: query string (kept for one release; prefer Authorization header)
        return trim((string)$this->_getParam('token', ''));
    }

    public function indexAction()
    {
        $this->_helper->layout->disableLayout();
        $this->_helper->viewRenderer->setNoRender(true);

        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');

        if (!Modules_AttackInbox_License::isPro()) {
            http_response_code(402);
            echo json_encode([
                'ok' => false,
                'error' => 'pro_required',
                'message' => Modules_AttackInbox_License::requireProMessage(),
            ]);
            return;
        }

        $tokenFile = pm_Context::getVarDir() . '/data/api.token';
        try {
            $token = $this->ensureTokenFile($tokenFile);
        } catch (Exception $e) {
            http_response_code(500);
            echo json_encode(['ok' => false, 'error' => 'token_unavailable']);
            return;
        }

        $given = $this->bearerToken();
        $authedPanel = false;
        try {
            $authedPanel = (bool)pm_Session::getClient()->isAdmin();
        } catch (Exception $e) {
            $authedPanel = false;
        }

        if (!$authedPanel && ($given === '' || !hash_equals($token, $given))) {
            http_response_code(401);
            echo json_encode(['ok' => false, 'error' => 'unauthorized']);
            return;
        }

        $rateKey = $authedPanel ? 'panel' : ('tok:' . substr(hash('sha256', $given), 0, 16));
        if ($this->rateLimited($rateKey, 60)) {
            http_response_code(429);
            echo json_encode(['ok' => false, 'error' => 'rate_limited']);
            return;
        }

        $view = strtolower(trim((string)$this->_getParam('view', 'events')));
        if ($view === 'metrics' || $view === 'prometheus') {
            $met = Modules_AttackInbox_Helper::run(['metrics']);
            if ($view === 'prometheus' && $met['ok'] && is_array($met['json']) && !empty($met['json']['prometheus'])) {
                header('Content-Type: text/plain; charset=utf-8');
                echo (string)$met['json']['prometheus'];
                return;
            }
            echo json_encode(($met['ok'] && is_array($met['json'])) ? $met['json'] : ['ok' => false, 'error' => 'metrics_unavailable'], JSON_UNESCAPED_SLASHES);
            return;
        }
        if ($view === 'summary') {
            $st = Modules_AttackInbox_Helper::run(['status']);
            $list = Modules_AttackInbox_Helper::run(['list', '--limit', '200']);
            $events = ($list['ok'] && is_array($list['json'])) ? $list['json'] : [];
            $active = 0;
            foreach ($events as $e) {
                if (is_array($e) && strtolower((string)($e['status'] ?? '')) === 'active') {
                    $active++;
                }
            }
            echo json_encode([
                'ok' => true,
                'product' => 'Attack Inbox',
                'plan' => 'Pro',
                'view' => 'summary',
                'active_events' => $active,
                'recent_count' => count($events),
                'sources' => ($st['ok'] && is_array($st['json'])) ? ($st['json']['sources'] ?? []) : [],
                'host' => gethostname(),
            ], JSON_UNESCAPED_SLASHES);
            return;
        }

        $list = Modules_AttackInbox_Helper::run(['list', '--limit', '1000']);
        $events = ($list['ok'] && is_array($list['json'])) ? $list['json'] : [];
        $events = Modules_AttackInbox_Plan::applyHistoryWindow($events);

        $hint = null;
        if ($authedPanel && strlen($token) >= 8) {
            $hint = substr($token, 0, 4) . '…' . substr($token, -4);
        }

        echo json_encode([
            'ok' => true,
            'product' => 'Attack Inbox',
            'plan' => 'Pro',
            'count' => count($events),
            'events' => $events,
            'api_token_hint' => $hint,
            'auth' => 'Prefer Authorization: Bearer <token> (query ?token= is deprecated)',
        ], JSON_UNESCAPED_SLASHES);
    }
}
