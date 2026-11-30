<?php
/**
 * Attack Inbox — Investigate IP (+ explain / preview / forensic / storyline / abuse).
 */
class InvestigateController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'inbox');
    }

    public function indexAction()
    {
        $this->view->pageTitle = 'Investigate — Attack Inbox';
        $ip = trim((string)$this->_getParam('ip', ''));
        $this->view->ip = $ip;
        $this->view->data = null;
        $this->view->explain = null;
        $this->view->preview = null;
        $this->view->forensic = null;
        $this->view->storyline = null;
        $this->view->abuse = null;
        $this->view->error = null;
        if ($ip === '' || !Modules_AttackInbox_Helper::isValidIp($ip)) {
            $this->view->error = 'Provide a valid IP.';
            return;
        }
        $args = ['investigate', '--ip', $ip, '--limit', '50'];
        if (Modules_AttackInbox_License::isPro()) {
            $args[] = '--geo';
        }
        $res = Modules_AttackInbox_Helper::run($args);
        if ($res['ok'] && is_array($res['json'])) {
            $this->view->data = $res['json'];
        } else {
            $this->view->error = substr((string)$res['raw'], 0, 300);
        }

        $ex = Modules_AttackInbox_Helper::run(['explain', '--ip', $ip]);
        if ($ex['ok'] && is_array($ex['json'])) {
            $this->view->explain = $ex['json'];
        }
        $pr = Modules_AttackInbox_Helper::run(['preview', '--ip', $ip]);
        if ($pr['ok'] && is_array($pr['json'])) {
            $this->view->preview = $pr['json'];
        }
        $fp = Modules_AttackInbox_Helper::run(['forensic-pack', '--ip', $ip]);
        if ($fp['ok'] && is_array($fp['json'])) {
            $this->view->forensic = $fp['json'];
        }

        if (Modules_AttackInbox_License::isPro()) {
            $st = Modules_AttackInbox_Helper::run(['storyline', '--ip', $ip, '--limit', '40']);
            if ($st['ok'] && is_array($st['json'])) {
                $this->view->storyline = $st['json'];
            }
            $ab = Modules_AttackInbox_Helper::run(['abuse-report', '--ip', $ip]);
            if ($ab['ok'] && is_array($ab['json'])) {
                $this->view->abuse = $ab['json'];
            }
        }
    }
}
