<?php
/**
 * Attack Inbox Pro — auto-response rules.
 */
class RulesController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'rules');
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
        $this->view->pageTitle = 'Auto-response — Attack Inbox';
        $this->view->proMessage = Modules_AttackInbox_License::requireProMessage();
        $rules = Modules_AttackInbox_Rules::load();
        if (!$rules) {
            $rules = Modules_AttackInbox_Rules::seedDefaults();
        }
        $file = Modules_AttackInbox_Rules::rulesFile();

        if ($this->getRequest()->isPost() && Modules_AttackInbox_License::isPro()) {
            $cidr = trim((string)$this->_getParam('cidr', ''));
            $action = trim((string)$this->_getParam('action', 'allowlist'));
            $source = trim((string)$this->_getParam('source', 'any'));
            if ($cidr !== '') {
                $rules = Modules_AttackInbox_Rules::upsert([
                    'id' => uniqid('r_', true),
                    'cidr' => $cidr,
                    'action' => in_array($action, ['allowlist', 'unban'], true) ? $action : 'allowlist',
                    'source' => $source,
                    'enabled' => true,
                    'created_at' => gmdate('c'),
                ]);
                if ($action === 'allowlist' || $action === 'unban') {
                    if (strpos($cidr, '/') === false) {
                        Modules_AttackInbox_Helper::run(['whitelist-add', '--ip', $cidr]);
                        Modules_AttackInbox_Helper::run(['unban', '--ip', $cidr]);
                    }
                }
                Modules_AttackInbox_Helper::run(['rules-apply']);
                $this->view->flash = 'Rule saved and applied (matching active bans).';
            }
        }

        $this->view->rules = $rules;
        $this->view->packs = [];
        if (Modules_AttackInbox_License::isPro()) {
            $packs = Modules_AttackInbox_Helper::run(['policy-packs']);
            if ($packs['ok'] && is_array($packs['json'])) {
                $this->view->packs = $packs['json']['packs'] ?? [];
            }
            $apply = trim((string)$this->_getParam('pack', ''));
            if ($apply !== '' && is_array($this->view->packs) && isset($this->view->packs[$apply])) {
                $res = Modules_AttackInbox_Helper::run(['policy-pack-apply', '--pack', $apply]);
                $pack = $this->view->packs[$apply];
                if (!empty($res['ok']) && is_array($res['json']) && !empty($res['json']['ok'])) {
                    $this->view->flash = 'Applied policy pack: ' . ($pack['label'] ?? $apply)
                        . ' (' . count($res['json']['upserted'] ?? []) . ' rules). '
                        . ($pack['note'] ?? '');
                } else {
                    $this->view->flash = 'Policy pack apply issue: ' . substr((string)$res['raw'], 0, 200);
                }
                $this->view->rules = Modules_AttackInbox_Rules::load();
            }
        }
    }
}

