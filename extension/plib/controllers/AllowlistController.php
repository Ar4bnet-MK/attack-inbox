<?php
/**
 * Attack Inbox by MK — Allowlist.
 */
class AllowlistController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'allowlist');
        $this->view->cssUrl = pm_Context::getBaseUrl() . 'css/attack-inbox.css';
        $this->view->urlInbox = pm_Context::getActionUrl('index', 'index');
        $this->view->urlAllowlist = pm_Context::getActionUrl('allowlist', 'index');
        $this->view->urlSettings = pm_Context::getActionUrl('settings', 'index');
        $this->view->urlExport = pm_Context::getActionUrl('export', 'index');
        $this->view->urlDigests = pm_Context::getActionUrl('digests', 'index');
        $this->view->urlRules = pm_Context::getActionUrl('rules', 'index');
        $this->view->urlInsights = pm_Context::getActionUrl('insights', 'index');
        $this->view->brand = 'MK';
        $this->view->product = 'Attack Inbox';
        $this->view->isPro = Modules_AttackInbox_License::isPro();
        $this->view->plan = Modules_AttackInbox_License::planLabel();
        $this->view->buyUrl = Modules_AttackInbox_License::BUY_URL;
        $this->view->navActive = 'allowlist';
    }

    public function indexAction()
    {
        $this->view->pageTitle = $this->lmsg('pageTitleAllowlist');
        $this->view->items = [];
        $this->view->error = null;
        $this->view->flash = null;
        $this->view->path = '';
        $this->view->cap = Modules_AttackInbox_Plan::allowlistCap();
        $this->view->modsecSync = Modules_AttackInbox_License::isPro();

        $list = Modules_AttackInbox_Helper::run(['whitelist-list']);
        $items = [];
        if ($list['ok'] && is_array($list['json'])) {
            $items = $list['json']['items'] ?? [];
            $this->view->path = (string)($list['json']['path'] ?? '');
        } elseif (!$list['ok']) {
            $this->view->error = substr((string)$list['raw'], 0, 300);
        }

        $ip = '';
        if ($this->getRequest()->isPost()) {
            $ip = trim((string)$this->_getParam('add', ''));
        }
        if ($ip !== '') {
            if (!Modules_AttackInbox_Helper::isValidIp($ip) && strpos($ip, '/') === false) {
                $this->view->error = 'Invalid IP address.';
            } elseif (!Modules_AttackInbox_License::isPro() && count($items) >= Modules_AttackInbox_Plan::FREE_ALLOWLIST_CAP) {
                $this->view->error = 'Free plan allowlist limit reached ('
                    . Modules_AttackInbox_Plan::FREE_ALLOWLIST_CAP
                    . '). Upgrade to Pro for unlimited allowlist + ModSecurity sync.';
            } else {
                $res = Modules_AttackInbox_Helper::run(['whitelist-add', '--ip', $ip]);
                Modules_AttackInbox_Helper::run(['unban', '--ip', $ip]);
                $this->view->flash = $res['ok']
                    ? ('Added ' . $ip . ' globally (Fail2ban + CrowdSec + ModSecurity).')
                    : ('Could not add IP: ' . substr((string)$res['raw'], 0, 200));
                $list = Modules_AttackInbox_Helper::run(['whitelist-list']);
                if ($list['ok'] && is_array($list['json'])) {
                    $items = $list['json']['items'] ?? [];
                }
            }
        }

        $this->view->items = $items;
        $this->view->count = count($items);
    }
}
