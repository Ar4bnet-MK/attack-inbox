<?php
/** Attack Inbox Pro — smart triage queue. */
class TriageController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'triage');
    }

    public function indexAction()
    {
        $this->view->pageTitle = 'Triage — Attack Inbox';
        $this->view->proMessage = Modules_AttackInbox_License::requireProMessage();
        $this->view->counts = [];
        $this->view->events = [];
        if (Modules_AttackInbox_License::isPro()) {
            $res = Modules_AttackInbox_Helper::run(['triage-list', '--limit', '100']);
            if ($res['ok'] && is_array($res['json'])) {
                $this->view->counts = $res['json']['counts'] ?? [];
                $this->view->events = $res['json']['events'] ?? [];
            }
        }
    }
}
