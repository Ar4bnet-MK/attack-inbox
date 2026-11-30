<?php
/** Attack Inbox Pro — action audit log. */
class AuditController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'audit');
    }

    public function indexAction()
    {
        $this->view->pageTitle = 'Audit — Attack Inbox';
        $this->view->proMessage = Modules_AttackInbox_License::requireProMessage();
        $this->view->items = [];
        if (!Modules_AttackInbox_License::isPro()) {
            return;
        }
        $res = Modules_AttackInbox_Helper::run(['audit-list', '--limit', '200']);
        if ($res['ok'] && is_array($res['json'])) {
            $this->view->items = $res['json']['items'] ?? [];
        }
    }
}
