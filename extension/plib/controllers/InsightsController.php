<?php
/**
 * Attack Inbox Pro — retention / charts / advanced search.
 */
class InsightsController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'insights');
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
        $this->view->pageTitle = 'Insights — Attack Inbox';
        $this->view->proMessage = Modules_AttackInbox_License::requireProMessage();
        $this->view->stats = ['by_source' => [], 'by_day' => [], 'top_ips' => []];
        $this->view->retentionDays = Modules_AttackInbox_License::isPro()
            ? Modules_AttackInbox_Plan::PRO_HISTORY_DAYS
            : 1;

        if (!Modules_AttackInbox_License::isPro()) {
            return;
        }

        $list = Modules_AttackInbox_Helper::run(['list', '--limit', '5000']);
        $events = ($list['ok'] && is_array($list['json'])) ? $list['json'] : [];
        $events = Modules_AttackInbox_Plan::applyHistoryWindow($events);

        $bySource = [];
        $byDay = [];
        $ips = [];
        foreach ($events as $e) {
            if (!is_array($e)) {
                continue;
            }
            $s = (string)($e['source'] ?? 'unknown');
            $bySource[$s] = ($bySource[$s] ?? 0) + 1;
            $day = substr((string)($e['ts'] ?? ''), 0, 10);
            if ($day) {
                $byDay[$day] = ($byDay[$day] ?? 0) + 1;
            }
            $ip = (string)($e['ip'] ?? '');
            if ($ip !== '') {
                $ips[$ip] = ($ips[$ip] ?? 0) + 1;
            }
        }
        arsort($ips);
        ksort($byDay);
        $this->view->stats = [
            'by_source' => $bySource,
            'by_day' => $byDay,
            'top_ips' => array_slice($ips, 0, 15, true),
            'total' => count($events),
        ];
    }
}
