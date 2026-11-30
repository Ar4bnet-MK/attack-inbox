<?php
/** Attack Inbox Pro — multi-server fleet scaffold. */
class FleetController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'fleet');
    }

    public function indexAction()
    {
        $this->view->pageTitle = 'Fleet — Attack Inbox';
        $this->view->proMessage = Modules_AttackInbox_License::requireProMessage();
        $this->view->flash = null;
        $this->view->servers = [];
        $this->view->poll = null;

        if ($this->getRequest()->isPost() && Modules_AttackInbox_License::isPro()) {
            $act = trim((string)$this->_getParam('act', 'add'));
            if ($act === 'add') {
                $name = trim((string)$this->_getParam('name', ''));
                $url = trim((string)$this->_getParam('url', ''));
                $token = trim((string)$this->_getParam('token', ''));
                $res = Modules_AttackInbox_Helper::run([
                    'fleet-add', '--name', $name, '--url', $url, '--token', $token,
                ]);
                $this->view->flash = !empty($res['ok']) ? "Added $name." : substr((string)$res['raw'], 0, 200);
            } elseif ($act === 'remove') {
                $name = trim((string)$this->_getParam('name', ''));
                Modules_AttackInbox_Helper::run(['fleet-remove', '--name', $name]);
                $this->view->flash = "Removed $name.";
            } elseif ($act === 'poll') {
                $res = Modules_AttackInbox_Helper::run(['fleet-poll']);
                if ($res['ok'] && is_array($res['json'])) {
                    $this->view->poll = $res['json'];
                    $this->view->flash = 'Fleet polled.';
                } else {
                    $this->view->flash = 'Poll failed: ' . substr((string)$res['raw'], 0, 200);
                }
            }
        }

        if (Modules_AttackInbox_License::isPro()) {
            $list = Modules_AttackInbox_Helper::run(['fleet-list']);
            if ($list['ok'] && is_array($list['json'])) {
                $this->view->servers = $list['json']['servers'] ?? [];
            }
            if ($this->view->poll === null) {
                $res = Modules_AttackInbox_Helper::run(['fleet-poll']);
                if ($res['ok'] && is_array($res['json'])) {
                    $this->view->poll = $res['json'];
                }
            }
        }
    }
}
