<?php
/** Attack Inbox — Tools hub (secondary features). */
class ToolsController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'tools');
    }

    public function indexAction()
    {
        $this->view->pageTitle = 'Tools — Attack Inbox';
        $this->view->chromeTitle = 'Tools';
        $this->view->chromeTagline = 'Detect · Defend · Notify';
        $pro = Modules_AttackInbox_License::isPro();
        $this->view->toolGroups = [
            [
                'title' => 'Detect',
                'items' => [
                    ['name' => 'Insights', 'desc' => 'Charts and top attackers', 'url' => $this->view->urlInsights, 'pro' => true],
                    ['name' => 'Domains', 'desc' => 'ModSecurity hits by host', 'url' => $this->view->urlDomains, 'pro' => true],
                    ['name' => 'Fleet', 'desc' => 'Multi-server API poll', 'url' => $this->view->urlFleet, 'pro' => true],
                    ['name' => 'Site CVE Watch', 'desc' => 'WordPress/Laravel/vBulletin CVE match', 'url' => $this->view->urlSiteCve, 'pro' => true],
                    ['name' => 'Harden', 'desc' => 'Exposure, SSL, PHP, FIM, persistence', 'url' => $this->view->urlHarden, 'pro' => false],
                    ['name' => 'Security score', 'desc' => 'Host posture 0–100', 'url' => $this->view->urlPosture, 'pro' => false],
                    ['name' => 'Health', 'desc' => 'Helper / cron / diagnostics', 'url' => $this->view->urlHealth, 'pro' => false],
                ],
            ],
            [
                'title' => 'Defend',
                'items' => [
                    ['name' => 'Rules', 'desc' => 'Auto-response + policy packs', 'url' => $this->view->urlRules, 'pro' => true],
                    ['name' => 'Watch', 'desc' => 'Watched IPs + alerts', 'url' => $this->view->urlWatch, 'pro' => true],
                    ['name' => 'Ops', 'desc' => 'Under Attack, playbooks, escalate', 'url' => $this->view->urlOps, 'pro' => true],
                    ['name' => 'Mutes', 'desc' => 'Snooze noisy IPs', 'url' => $this->view->urlMutes, 'pro' => true],
                ],
            ],
            [
                'title' => 'Notify & export',
                'items' => [
                    ['name' => 'Digests', 'desc' => 'Scheduled email summaries', 'url' => $this->view->urlDigests, 'pro' => true],
                    ['name' => 'Webhooks', 'desc' => 'Slack / Telegram / Teams / PagerDuty', 'url' => $this->view->urlWebhooks, 'pro' => true],
                    ['name' => 'Export', 'desc' => 'CSV download', 'url' => $this->view->urlExport, 'pro' => true],
                    ['name' => 'Audit', 'desc' => 'Action history', 'url' => $this->view->urlAudit, 'pro' => true],
                    ['name' => 'Metrics API', 'desc' => 'Prometheus/JSON metrics', 'url' => pm_Context::getActionUrl('api', 'index') . '?view=metrics', 'pro' => true],
                ],
            ],
        ];
        $this->view->isPro = $pro;
    }
}
