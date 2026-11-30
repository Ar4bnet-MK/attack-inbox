<?php
/**
 * Attack Inbox Pro — CSV export.
 */
class ExportController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'export');
        $this->view->cssUrl = pm_Context::getBaseUrl() . 'css/attack-inbox.css';
        $this->view->urlInbox = pm_Context::getActionUrl('index', 'index');
        $this->view->urlAllowlist = pm_Context::getActionUrl('allowlist', 'index');
        $this->view->urlSettings = pm_Context::getActionUrl('settings', 'index');
        $this->view->urlExport = pm_Context::getActionUrl('export', 'index');
        $this->view->urlDigests = pm_Context::getActionUrl('digests', 'index');
        $this->view->urlRules = pm_Context::getActionUrl('rules', 'index');
        $this->view->urlInsights = pm_Context::getActionUrl('insights', 'index');
        $this->view->isPro = Modules_AttackInbox_License::isPro();
        $this->view->plan = Modules_AttackInbox_License::planLabel();
        $this->view->buyUrl = Modules_AttackInbox_License::BUY_URL;
        $this->view->brand = 'MK';
    }

    public function indexAction()
    {
        $this->view->pageTitle = 'Export — Attack Inbox';
        $this->view->proMessage = Modules_AttackInbox_License::requireProMessage();
    }

    public function csvAction()
    {
        if (!Modules_AttackInbox_License::isPro()) {
            $this->_status->addMessage('error', Modules_AttackInbox_License::requireProMessage());
            $this->_redirect('export/index');
            return;
        }
        $list = Modules_AttackInbox_Helper::run(['list', '--limit', (string)Modules_AttackInbox_Plan::eventCap()]);
        $rows = ($list['ok'] && is_array($list['json'])) ? $list['json'] : [];
        $rows = Modules_AttackInbox_Plan::applyHistoryWindow($rows);

        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="attack-inbox-export.csv"');
        $out = fopen('php://output', 'w');
        fputcsv($out, ['ts', 'source', 'ip', 'action', 'reason', 'status', 'target']);
        foreach ($rows as $e) {
            if (!is_array($e)) {
                continue;
            }
            fputcsv($out, [
                $e['ts'] ?? '',
                $e['source'] ?? '',
                $e['ip'] ?? '',
                $e['action'] ?? '',
                $e['reason'] ?? '',
                $e['status'] ?? '',
                $e['target'] ?? '',
            ]);
        }
        fclose($out);
        exit;
    }
}
