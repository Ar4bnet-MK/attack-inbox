<?php
/** Attack Inbox Pro — ModSecurity per-domain view. */
class DomainsController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'domains');
    }

    public function indexAction()
    {
        $this->view->pageTitle = 'Domains — Attack Inbox';
        $this->view->proMessage = Modules_AttackInbox_License::requireProMessage();
        $this->view->domains = [];
        if (!Modules_AttackInbox_License::isPro()) {
            return;
        }
        $res = Modules_AttackInbox_Helper::run(['domains', '--limit', '1000']);
        if ($res['ok'] && is_array($res['json'])) {
            $this->view->domains = $res['json']['domains'] ?? [];
        }
    }
}
