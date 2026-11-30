<?php
/** Shared view bootstrapping for Attack Inbox screens. */
class Modules_AttackInbox_Ui
{
    public static function boot($view, string $active = 'inbox'): void
    {
        $view->cssUrl = pm_Context::getBaseUrl() . 'css/attack-inbox.css';
        $view->urlInbox = pm_Context::getActionUrl('index', 'index');
        $view->urlAllowlist = pm_Context::getActionUrl('allowlist', 'index');
        $view->urlSettings = pm_Context::getActionUrl('settings', 'index');
        $view->urlExport = pm_Context::getActionUrl('export', 'index');
        $view->urlDigests = pm_Context::getActionUrl('digests', 'index');
        $view->urlRules = pm_Context::getActionUrl('rules', 'index');
        $view->urlInsights = pm_Context::getActionUrl('insights', 'index');
        $view->urlAudit = pm_Context::getActionUrl('audit', 'index');
        $view->urlMutes = pm_Context::getActionUrl('mutes', 'index');
        $view->urlWebhooks = pm_Context::getActionUrl('webhooks', 'index');
        $view->urlDomains = pm_Context::getActionUrl('domains', 'index');
        $view->urlTriage = pm_Context::getActionUrl('triage', 'index');
        $view->urlWatch = pm_Context::getActionUrl('watch', 'index');
        $view->urlOps = pm_Context::getActionUrl('ops', 'index');
        $view->urlFleet = pm_Context::getActionUrl('fleet', 'index');
        $view->urlPosture = pm_Context::getActionUrl('posture', 'index');
        $view->urlTools = pm_Context::getActionUrl('tools', 'index');
        $view->urlInvestigate = pm_Context::getActionUrl('investigate', 'index');
        $view->urlSiteCve = pm_Context::getActionUrl('sitecve', 'index');
        $view->urlHealth = pm_Context::getActionUrl('health', 'index');
        $view->urlHarden = pm_Context::getActionUrl('harden', 'index');
        $view->isPro = Modules_AttackInbox_License::isPro();
        $view->plan = Modules_AttackInbox_License::planLabel();
        $view->buyUrl = Modules_AttackInbox_License::BUY_URL;
        $view->brand = 'MK';
        $view->navActive = $active;
        $view->brandData = [];
        $view->badgeHtml = '';
    }

    public static function loadBrand($view): void
    {
        $brandRes = Modules_AttackInbox_Helper::run(['brand-get']);
        // Always keep MK attribution in the panel UI even if helper fails
        $fallback = [
            'product' => 'Attack Inbox',
            'vendor' => 'MK',
            'badge' => true,
            'locked' => true,
            'display_name' => '',
            'url' => 'https://addons.ar4bnet.com/product/attack-inbox',
        ];
        if (!empty($brandRes['ok']) && is_array($brandRes['json'])) {
            $b = $brandRes['json']['brand'] ?? [];
            if (!is_array($b)) {
                $b = [];
            }
            $b = array_merge($fallback, $b);
            $b['product'] = 'Attack Inbox';
            $b['vendor'] = 'MK';
            $b['badge'] = true;
            $b['locked'] = true;
            $view->brand = 'Attack Inbox';
            $view->brandData = $b;
            $html = (string)($brandRes['json']['badge_html'] ?? '');
            if ($html === '' || stripos($html, 'MK') === false) {
                $html = '<a href="https://addons.ar4bnet.com/product/attack-inbox" rel="noopener" style="font:12px sans-serif;color:#0f766e;text-decoration:none">Protected by Attack Inbox by MK</a>';
            }
            $view->badgeHtml = $html;
            return;
        }
        $view->brand = 'Attack Inbox';
        $view->brandData = $fallback;
        $view->badgeHtml = '<a href="https://addons.ar4bnet.com/product/attack-inbox" rel="noopener" style="font:12px sans-serif;color:#0f766e;text-decoration:none">Protected by Attack Inbox by MK</a>';
    }
}
