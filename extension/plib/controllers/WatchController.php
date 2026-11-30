<?php
/** Attack Inbox Pro — watched IPs. */
class WatchController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'watch');
    }

    public function indexAction()
    {
        $this->view->pageTitle = 'Watch — Attack Inbox';
        $this->view->proMessage = Modules_AttackInbox_License::requireProMessage();
        $this->view->items = [];
        $this->view->flash = null;
        $prefill = trim((string)$this->_getParam('ip', ''));
        $this->view->prefillIp = Modules_AttackInbox_Helper::isValidIp($prefill) ? $prefill : '';

        if ($this->getRequest()->isPost() && Modules_AttackInbox_License::isPro()) {
            $act = trim((string)$this->_getParam('act', 'add'));
            $ip = trim((string)$this->_getParam('ip', ''));
            if ($act === 'remove' && Modules_AttackInbox_Helper::isValidIp($ip)) {
                Modules_AttackInbox_Helper::run(['watch-remove', '--ip', $ip]);
                $this->view->flash = "Removed $ip from watchlist.";
            } elseif (Modules_AttackInbox_Helper::isValidIp($ip)) {
                $note = trim((string)$this->_getParam('note', ''));
                Modules_AttackInbox_Helper::run(['watch-add', '--ip', $ip, '--note', $note]);
                $this->view->flash = "Watching $ip.";
            }
        }

        if (Modules_AttackInbox_License::isPro()) {
            $res = Modules_AttackInbox_Helper::run(['watch-list']);
            if ($res['ok'] && is_array($res['json'])) {
                $this->view->items = $res['json']['items'] ?? [];
            }
        }
    }
}
