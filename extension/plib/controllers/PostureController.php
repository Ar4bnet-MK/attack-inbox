<?php
/** Attack Inbox — host security posture score (Free). */
class PostureController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'posture');
    }

    public function indexAction()
    {
        $this->view->pageTitle = 'Security score — Attack Inbox';
        $this->view->error = null;
        $this->view->scan = null;
        $res = Modules_AttackInbox_Helper::run(['posture-scan']);
        if (is_array($res['json']) && !empty($res['json']['checks'])) {
            $this->view->scan = $res['json'];
            if (empty($res['ok'])) {
                $this->view->error = 'Posture scan reported issues: ' . substr((string)$res['raw'], 0, 240);
            }
        } elseif (is_array($res['json']) && !empty($res['json']['ok'])) {
            $this->view->scan = $res['json'];
        } else {
            $raw = trim((string)$res['raw']);
            $this->view->error = $raw !== ''
                ? substr($raw, 0, 500)
                : 'Posture scan returned no data. Check Health → Helper status.';
        }
    }
}
