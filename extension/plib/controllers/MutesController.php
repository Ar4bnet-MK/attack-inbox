<?php
/** Attack Inbox Pro — mute / snooze IPs. */
class MutesController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'mutes');
    }

    public function indexAction()
    {
        $this->view->pageTitle = 'Mutes — Attack Inbox';
        $this->view->proMessage = Modules_AttackInbox_License::requireProMessage();
        $this->view->items = [];
        $this->view->flash = null;

        if ($this->getRequest()->isPost() && Modules_AttackInbox_License::isPro()) {
            $ip = trim((string)$this->_getParam('ip', ''));
            $hours = (int)$this->_getParam('hours', 24);
            $reason = trim((string)$this->_getParam('reason', ''));
            if (Modules_AttackInbox_Helper::isValidIp($ip)) {
                Modules_AttackInbox_Helper::run(['mute-add', '--ip', $ip, '--hours', (string)$hours, '--reason', $reason]);
                $this->view->flash = "Muted $ip for {$hours}h.";
            }
        }

        if (Modules_AttackInbox_License::isPro()) {
            $res = Modules_AttackInbox_Helper::run(['mute-list']);
            if ($res['ok'] && is_array($res['json'])) {
                $this->view->items = $res['json']['items'] ?? [];
            }
        }
    }
}
