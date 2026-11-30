<?php
/**
 * Attack Inbox — Harden hub (easy+medium PDF features).
 * Free: harden-scan summary pieces; Pro: FIM, WP deep, perms fix, login geo, ports drift, reports.
 */
class HardenController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'harden');
    }

    public function indexAction()
    {
        $this->view->pageTitle = 'Harden — Attack Inbox';
        $this->view->proMessage = Modules_AttackInbox_License::requireProMessage();
        $this->view->flash = null;
        $this->view->tab = trim((string)$this->_getParam('tab', 'overview'));
        $tabs = ['overview','fim','persist','wp','perms','login','ports','report'];
        if (!in_array($this->view->tab, $tabs, true)) {
            $this->view->tab = 'overview';
        }

        $this->view->harden = null;
        $this->view->fim = null;
        $this->view->persist = null;
        $this->view->wp = null;
        $this->view->perms = null;
        $this->view->login = null;
        $this->view->ports = null;
        $this->view->report = null;

        if ($this->getRequest()->isPost()) {
            $act = trim((string)$this->_getParam('act', ''));
            if ($act === 'harden-scan') {
                $res = Modules_AttackInbox_Helper::run(['harden-scan', '--limit', '15']);
                $this->view->flash = !empty($res['ok']) ? 'Harden scan completed.' : ('Scan issue: ' . substr((string)$res['raw'], 0, 160));
                $this->view->tab = 'overview';
            } elseif ($act === 'fim-baseline' && Modules_AttackInbox_License::isPro()) {
                Modules_AttackInbox_Helper::run(['fim-baseline', '--limit', '15']);
                $this->view->flash = 'FIM baseline saved.';
                $this->view->tab = 'fim';
            } elseif ($act === 'fim-scan' && Modules_AttackInbox_License::isPro()) {
                $res = Modules_AttackInbox_Helper::run(['fim-scan']);
                $this->view->flash = !empty($res['ok']) ? 'FIM scan completed.' : substr((string)$res['raw'], 0, 160);
                $this->view->tab = 'fim';
            } elseif ($act === 'persist-scan') {
                Modules_AttackInbox_Helper::run(['persist-scan']);
                $this->view->flash = 'Persistence scan completed.';
                $this->view->tab = 'persist';
            } elseif ($act === 'wp-deep' && Modules_AttackInbox_License::isPro()) {
                Modules_AttackInbox_Helper::run(['wp-deep-audit', '--limit', '15']);
                $this->view->flash = 'WordPress deep audit completed.';
                $this->view->tab = 'wp';
            } elseif ($act === 'perms-audit' && Modules_AttackInbox_License::isPro()) {
                $args = ['perms-audit', '--limit', '10'];
                if ($this->_getParam('fix')) {
                    $args[] = '--fix';
                }
                Modules_AttackInbox_Helper::run($args);
                $this->view->flash = $this->_getParam('fix') ? 'Permissions audited + fix attempted.' : 'Permissions audited (dry).';
                $this->view->tab = 'perms';
            } elseif ($act === 'login-audit' && Modules_AttackInbox_License::isPro()) {
                Modules_AttackInbox_Helper::run(['login-audit']);
                $this->view->flash = 'Login audit completed.';
                $this->view->tab = 'login';
            } elseif ($act === 'ports-save' && Modules_AttackInbox_License::isPro()) {
                Modules_AttackInbox_Helper::run(['baseline-ports', '--save']);
                $this->view->flash = 'Ports baseline saved.';
                $this->view->tab = 'ports';
            } elseif ($act === 'ports-diff' && Modules_AttackInbox_License::isPro()) {
                Modules_AttackInbox_Helper::run(['baseline-ports']);
                $this->view->flash = 'Ports drift checked.';
                $this->view->tab = 'ports';
            } elseif ($act === 'report' && Modules_AttackInbox_License::isPro()) {
                $domain = trim((string)$this->_getParam('domain', ''));
                $args = ['report-monthly'];
                if ($domain !== '') {
                    $args[] = '--domain';
                    $args[] = $domain;
                }
                $res = Modules_AttackInbox_Helper::run($args);
                $this->view->report = ($res['ok'] && is_array($res['json'])) ? $res['json'] : null;
                $this->view->flash = !empty($res['ok']) ? 'Monthly report generated.' : substr((string)$res['raw'], 0, 160);
                $this->view->tab = 'report';
            }
        }

        // Load last results
        $this->view->harden = $this->_loadJson('harden_last.json');
        if ($this->view->tab === 'overview' && !$this->view->harden) {
            $res = Modules_AttackInbox_Helper::run(['harden-scan', '--limit', '10']);
            if ($res['ok'] && is_array($res['json'])) {
                $this->view->harden = $res['json'];
            }
        }
        if (Modules_AttackInbox_License::isPro() || $this->view->tab === 'persist') {
            $this->view->persist = $this->_loadJson('persist_last.json');
        }
        if (Modules_AttackInbox_License::isPro()) {
            $this->view->fim = $this->_loadJson('fim_last.json');
            $this->view->wp = $this->_loadJson('wp_deep_last.json');
            $this->view->perms = $this->_loadJson('perms_last.json');
            $this->view->login = $this->_loadJson('login_audit_last.json');
            $this->view->ports = $this->_loadJson('ports_drift_last.json') ?: $this->_loadJson('ports_baseline.json');
        }
    }

    private function _loadJson(string $name): ?array
    {
        $f = pm_Context::getVarDir() . '/data/' . $name;
        if (!is_file($f)) {
            return null;
        }
        $j = json_decode((string)file_get_contents($f), true);
        return is_array($j) ? $j : null;
    }
}
