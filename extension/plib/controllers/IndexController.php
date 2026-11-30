<?php
/**
 * Attack Inbox by MK — Inbox (defensive; must not break panel).
 */
class IndexController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'inbox');
        $this->view->product = 'Attack Inbox';
    }

    public function indexAction()
    {
        $this->view->pageTitle = $this->lmsg('pageTitle');
        $this->view->events = [];
        $this->view->status = [];
        $this->view->error = null;
        $this->view->flash = null;
        $this->view->lockoutWarnings = [];
        $this->view->historyNote = Modules_AttackInbox_License::isPro()
            ? ('Pro history: ' . Modules_AttackInbox_Plan::PRO_HISTORY_DAYS . ' days')
            : ('Free history: ' . Modules_AttackInbox_Plan::FREE_HISTORY_HOURS . 'h / '
                . Modules_AttackInbox_Plan::FREE_EVENT_CAP . ' events');

        $source = strtolower(trim((string)$this->_getParam('source', 'all')));
        $status = strtolower(trim((string)$this->_getParam('status', 'all')));
        $q = trim((string)$this->_getParam('q', ''));
        $allowedStatus = ['all', 'active', 'resolved', 'info', 'unbanned'];
        if (!in_array($status, $allowedStatus, true)) {
            $status = 'all';
        }

        $st = Modules_AttackInbox_Helper::run(['status']);
        $available = ['all'];
        if ($st['ok'] && is_array($st['json'])) {
            $this->view->status = $st['json'];
            $src = $st['json']['sources'] ?? [];
            if (!empty($src['fail2ban'])) {
                $available[] = 'fail2ban';
            }
            if (!empty($src['crowdsec'])) {
                $available[] = 'crowdsec';
            }
            if (!empty($src['modsecurity_audit_log'])) {
                $available[] = 'modsecurity';
            }
        } else {
            $available = ['all', 'fail2ban', 'crowdsec', 'modsecurity'];
        }
        if (!in_array($source, $available, true)) {
            $source = 'all';
        }

        $this->view->filterSource = $source;
        $this->view->filterStatus = $status;
        $this->view->filterQ = $q;

        // Collect only when requested (slow path)
        if ($this->_getParam('collect')) {
            $c = Modules_AttackInbox_Helper::run(['collect']);
            if (!$c['ok']) {
                $this->view->flash = 'Collect warning: ' . substr((string)$c['raw'], 0, 200);
            } else {
                $this->view->flash = 'Collected latest events.';
            }
        }

        // Fast path first: list events for the table
        $limit = (string)min(5000, Modules_AttackInbox_Plan::eventCap());
        $list = Modules_AttackInbox_Helper::run(['list', '--limit', $limit]);
        if ($list['ok'] && is_array($list['json'])) {
            $windowed = Modules_AttackInbox_Plan::applyHistoryWindow($list['json']);
            $this->view->events = Modules_AttackInbox_Helper::filterEvents(
                $windowed,
                $source,
                $status,
                $q
            );
            $this->view->eventsTotal = count($windowed);
            $this->view->eventsShown = count($this->view->events);
        } elseif (!$list['ok']) {
            $this->view->error = $this->lmsg('helperError') . ' ' . substr((string)$list['raw'], 0, 300);
            $this->view->eventsTotal = 0;
            $this->view->eventsShown = 0;
        }

        // Lockout check last (cached ~45s, single-pass ban scan)
        $lock = Modules_AttackInbox_Helper::run(['lockout-check']);
        if ($lock['ok'] && is_array($lock['json'])) {
            $this->view->lockoutWarnings = $lock['json']['warnings'] ?? [];
        }
    }

    public function unbanAction()
    {
        if (!$this->getRequest()->isPost()) {
            $this->_redirect('index/index');
            return;
        }
        $ip = trim((string)$this->_getParam('ip', ''));
        if ($ip !== '' && Modules_AttackInbox_Helper::isValidIp($ip)) {
            $res = Modules_AttackInbox_Helper::run(['unban', '--ip', $ip]);
            $msg = "Unban requested for $ip.";
            if ($res['ok'] && is_array($res['json'])) {
                $v = $res['json']['verify'] ?? null;
                if (is_array($v)) {
                    if (!empty($v['clear'])) {
                        $msg .= ' Verified clear on Fail2ban + CrowdSec.';
                    } else {
                        $fb = !empty($v['fail2ban_jails']) ? ('F2B:' . implode(',', $v['fail2ban_jails'])) : '';
                        $cs = !empty($v['crowdsec_banned']) ? ' CrowdSec still listed.' : '';
                        $msg .= ' Diff: still present ' . trim($fb . $cs);
                    }
                }
            }
            try {
                $this->_status->addMessage('info', $msg);
            } catch (Exception $e) {
            }
        }
        $this->_redirect('index/index');
    }

    public function whitelistAction()
    {
        if (!$this->getRequest()->isPost()) {
            $this->_redirect('index/index');
            return;
        }
        $ip = trim((string)$this->_getParam('ip', ''));
        if ($ip !== '' && Modules_AttackInbox_Helper::isValidIp($ip)) {
            $list = Modules_AttackInbox_Helper::run(['whitelist-list']);
            $items = ($list['ok'] && is_array($list['json'])) ? ($list['json']['items'] ?? []) : [];
            if (!Modules_AttackInbox_License::isPro() && count($items) >= Modules_AttackInbox_Plan::FREE_ALLOWLIST_CAP) {
                Modules_AttackInbox_Helper::run(['unban', '--ip', $ip]);
                try {
                    $this->_status->addMessage('warning', 'Free allowlist cap reached. IP unbanned only.');
                } catch (Exception $e) {
                }
            } else {
                Modules_AttackInbox_Helper::run(['whitelist-add', '--ip', $ip]);
                Modules_AttackInbox_Helper::run(['unban', '--ip', $ip]);
            }
        }
        $this->_redirect('index/index');
    }

    /** Pro: mark false positive = allowlist + note */
    public function fpAction()
    {
        if (!$this->getRequest()->isPost()) {
            $this->_redirect('index/index');
            return;
        }
        $ip = trim((string)$this->_getParam('ip', ''));
        $note = trim((string)$this->_getParam('note', 'false positive'));
        if (!Modules_AttackInbox_License::isPro()) {
            try {
                $this->_status->addMessage('error', Modules_AttackInbox_License::requireProMessage());
            } catch (Exception $e) {
            }
            $this->_redirect('index/index');
            return;
        }
        if ($ip !== '' && Modules_AttackInbox_Helper::isValidIp($ip)) {
            Modules_AttackInbox_Helper::run(['false-positive', '--ip', $ip, '--note', $note]);
            try {
                $this->_status->addMessage('info', "Marked false positive and allowlisted $ip.");
            } catch (Exception $e) {
            }
        }
        $this->_redirect(pm_Context::getActionUrl('investigate', 'index') . '?ip=' . urlencode($ip));
    }


    public function bulkAction()
    {
        if (!$this->getRequest()->isPost()) {
            $this->_redirect('index/index');
            return;
        }
        $act = trim((string)$this->_getParam('act', ''));
        $ipsRaw = $this->_getParam('ips', []);
        if (!is_array($ipsRaw)) {
            $ipsRaw = preg_split('/[\s,;]+/', (string)$ipsRaw) ?: [];
        }
        $ips = [];
        foreach ($ipsRaw as $ip) {
            $ip = trim((string)$ip);
            if ($ip !== '' && Modules_AttackInbox_Helper::isValidIp($ip)) {
                $ips[] = $ip;
            }
        }
        $ips = array_values(array_unique($ips));
        if (!$ips || !in_array($act, ['unban', 'allow'], true)) {
            try { $this->_status->addMessage('warning', 'Select IPs and an action.'); } catch (Exception $e) {}
            $this->_redirect('index/index');
            return;
        }
        $joined = implode(',', array_slice($ips, 0, 50));
        if ($act === 'unban') {
            $res = Modules_AttackInbox_Helper::run(['bulk-unban', '--ips', $joined]);
            $msg = 'Bulk unban: ' . count($ips) . ' IP(s).';
        } else {
            if (!Modules_AttackInbox_License::isPro()) {
                $list = Modules_AttackInbox_Helper::run(['whitelist-list']);
                $have = ($list['ok'] && is_array($list['json'])) ? count($list['json']['items'] ?? []) : 0;
                $room = max(0, Modules_AttackInbox_Plan::FREE_ALLOWLIST_CAP - $have);
                if ($room <= 0) {
                    try { $this->_status->addMessage('warning', 'Free allowlist cap reached.'); } catch (Exception $e) {}
                    $this->_redirect('index/index');
                    return;
                }
                $ips = array_slice($ips, 0, $room);
                $joined = implode(',', $ips);
            }
            $res = Modules_AttackInbox_Helper::run(['bulk-allow', '--ips', $joined]);
            $msg = 'Bulk allow: ' . count($ips) . ' IP(s).';
        }
        if (empty($res['ok'])) {
            $msg .= ' Issue: ' . substr((string)$res['raw'], 0, 160);
        }
        try { $this->_status->addMessage('info', $msg); } catch (Exception $e) {}
        $this->_redirect('index/index');
    }

    public function allowlistAction()
    {
        $this->_redirect('allowlist/index');
    }

    public function settingsAction()
    {
        $this->_redirect('settings/index');
    }
}
