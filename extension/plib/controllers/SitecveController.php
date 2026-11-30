<?php
/** Attack Inbox Pro — Site CVE Watch (local vhost inventory + CVE match). */
class SitecveController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'sitecve');
    }

    public function indexAction()
    {
        $this->view->pageTitle = 'Site CVE Watch — Attack Inbox';
        $this->view->proMessage = Modules_AttackInbox_License::requireProMessage();
        $this->view->scan = null;
        $this->view->error = '';
        if (!Modules_AttackInbox_License::isPro()) {
            return;
        }
        if (!empty($_GET['refresh_db'])) {
            Modules_AttackInbox_Helper::run(['cve-db-refresh', '--force']);
        }
        $res = Modules_AttackInbox_Helper::run(['site-cve-scan']);
        if (!empty($res['ok']) && is_array($res['json'])) {
            $this->view->scan = $res['json'];
        } else {
            $this->view->error = (string)($res['error'] ?? $res['stderr'] ?? 'Site CVE scan failed');
        }
    }
}
