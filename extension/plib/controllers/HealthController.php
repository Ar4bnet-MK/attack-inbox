<?php
/** Attack Inbox Free — Health / Diagnostics (#24). */
class HealthController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'health');
    }

    public function indexAction()
    {
        $this->view->pageTitle = 'Health — Attack Inbox';
        $this->view->error = null;
        $this->view->health = null;
        $res = Modules_AttackInbox_Helper::run(['health-check']);
        if ($res['ok'] && is_array($res['json'])) {
            $this->view->health = $res['json'];
        } else {
            // helper may return ok:false with useful JSON
            if (is_array($res['json'])) {
                $this->view->health = $res['json'];
            } else {
                $this->view->error = substr((string)$res['raw'], 0, 400);
            }
        }
    }
}
