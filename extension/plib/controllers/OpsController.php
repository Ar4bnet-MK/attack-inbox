<?php
/**
 * Attack Inbox Pro — Ops hub:
 * safe browse, quiet hours, playbooks, SLA, rollback, baselines.
 */
class OpsController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'ops');
    }

    public function indexAction()
    {
        $this->view->pageTitle = 'Ops — Attack Inbox';
        $this->view->proMessage = Modules_AttackInbox_License::requireProMessage();
        $this->view->flash = null;
        $this->view->tab = trim((string)$this->_getParam('tab', 'safe'));
        if (!in_array($this->view->tab, ['safe','quiet','playbooks','peer','sla','rollback','baselines','attack','escalate'], true)) {
            $this->view->tab = 'safe';
        }
        $this->view->underAttack = null;
        $this->view->escalateResult = null;

        $this->view->safeList = [];
        $this->view->quiet = [];
        $this->view->playbooks = [];
        $this->view->sla = null;
        $this->view->rollback = [];
        $this->view->baselines = null;
        $this->view->peer = null;
        $this->view->playbookResult = null;

        if ($this->getRequest()->isPost() && Modules_AttackInbox_License::isPro()) {
            $act = trim((string)$this->_getParam('act', ''));
            if ($act === 'safe-browse') {
                $domain = trim((string)$this->_getParam('domain', ''));
                $minutes = (int)$this->_getParam('minutes', 15);
                if ($domain !== '') {
                    Modules_AttackInbox_Helper::run([
                        'safe-browse', '--domain', $domain, '--minutes', (string)max(1, min(240, $minutes)),
                    ]);
                    $this->view->flash = "Safe browse window set for $domain.";
                    $this->view->tab = 'safe';
                }
            } elseif ($act === 'quiet-hours') {
                $enabled = $this->_getParam('enabled') ? '1' : '0';
                $start = trim((string)$this->_getParam('start', '22:00'));
                $end = trim((string)$this->_getParam('end', '07:00'));
                Modules_AttackInbox_Helper::run([
                    'quiet-hours', '--enabled', $enabled, '--start', $start, '--end', $end,
                ]);
                $this->view->flash = 'Quiet hours saved.';
                $this->view->tab = 'quiet';
            } elseif ($act === 'rollback-run') {
                Modules_AttackInbox_Helper::run(['rollback-run']);
                $this->view->flash = 'Allowlist rollback applied.';
                $this->view->tab = 'rollback';
            } elseif ($act === 'playbook-run') {
                $pid = trim((string)$this->_getParam('playbook', ''));
                $domain = trim((string)$this->_getParam('domain', ''));
                $ip = trim((string)$this->_getParam('ip', ''));
                $args = ['playbook-run', '--id', $pid];
                if ($domain !== '') { $args[] = '--domain'; $args[] = $domain; }
                if ($ip !== '') { $args[] = '--ip'; $args[] = $ip; }
                $res = Modules_AttackInbox_Helper::run($args);
                $this->view->flash = !empty($res['ok'])
                    ? ('Playbook ran: ' . $pid)
                    : ('Playbook failed: ' . substr((string)$res['raw'], 0, 200));
                $this->view->playbookResult = ($res['ok'] && is_array($res['json'])) ? $res['json'] : null;
                $this->view->tab = 'playbooks';
            } elseif ($act === 'retention-run') {
                $days = (int)$this->_getParam('days', 90);
                Modules_AttackInbox_Helper::run(['retention-run', '--days', (string)max(1, min(365, $days))]);
                $this->view->flash = "Retention cleanup ran ({$days}d).";
                $this->view->tab = 'baselines';
            } elseif ($act === 'under-attack-on') {
                $minutes = (int)$this->_getParam('minutes', 60);
                $res = Modules_AttackInbox_Helper::run([
                    'under-attack', '--minutes', (string)max(5, min(720, $minutes)),
                ]);
                $this->view->flash = !empty($res['ok']) ? 'Under Attack mode enabled.' : substr((string)$res['raw'], 0, 160);
                $this->view->tab = 'attack';
            } elseif ($act === 'under-attack-off') {
                Modules_AttackInbox_Helper::run(['under-attack', '--off']);
                $this->view->flash = 'Under Attack mode disabled.';
                $this->view->tab = 'attack';
            } elseif ($act === 'ban-escalate') {
                $ip = trim((string)$this->_getParam('ip', ''));
                if ($ip !== '' && Modules_AttackInbox_Helper::isValidIp($ip)) {
                    $res = Modules_AttackInbox_Helper::run(['ban-escalate', '--ip', $ip]);
                    $this->view->escalateResult = ($res['ok'] && is_array($res['json'])) ? $res['json'] : null;
                    $this->view->flash = !empty($res['ok']) ? ('Escalated ban for ' . $ip) : substr((string)$res['raw'], 0, 160);
                }
                $this->view->tab = 'escalate';
            }
        }

        if (Modules_AttackInbox_License::isPro()) {
            $sb = Modules_AttackInbox_Helper::run(['safe-browse-list']);
            if ($sb['ok'] && is_array($sb['json'])) {
                $this->view->safeList = $sb['json']['items'] ?? ($sb['json']['windows'] ?? []);
            }
            $qh = Modules_AttackInbox_Helper::run(['quiet-hours']);
            if ($qh['ok'] && is_array($qh['json'])) {
                $this->view->quiet = $qh['json']['config'] ?? $qh['json'];
            }
            $pb = Modules_AttackInbox_Helper::run(['playbooks']);
            if ($pb['ok'] && is_array($pb['json'])) {
                $raw = $pb['json']['playbooks'] ?? [];
                if (is_array($raw) && $raw && !isset($raw[0])) {
                    $norm = [];
                    foreach ($raw as $id => $item) {
                        if (!is_array($item)) { continue; }
                        $item['id'] = (string)$id;
                        $norm[] = $item;
                    }
                    $this->view->playbooks = $norm;
                } else {
                    $this->view->playbooks = is_array($raw) ? $raw : [];
                }
            }
            $sla = Modules_AttackInbox_Helper::run(['sla']);
            if ($sla['ok'] && is_array($sla['json'])) {
                $this->view->sla = $sla['json'];
            }
            $rb = Modules_AttackInbox_Helper::run(['rollback-list']);
            if ($rb['ok'] && is_array($rb['json'])) {
                $this->view->rollback = $rb['json']['items'] ?? ($rb['json']['entries'] ?? []);
            }
            $base = Modules_AttackInbox_Helper::run(['baselines']);
            if ($base['ok'] && is_array($base['json'])) {
                $this->view->baselines = $base['json'];
            }
            $peer = Modules_AttackInbox_Helper::run(['peer-intel', '--limit', '40']);
            if ($peer['ok'] && is_array($peer['json'])) {
                $this->view->peer = $peer['json'];
            }
            $uaFile = pm_Context::getVarDir() . '/data/under_attack.json';
            if (is_file($uaFile)) {
                $j = json_decode((string)file_get_contents($uaFile), true);
                if (is_array($j)) {
                    $this->view->underAttack = $j;
                }
            }
        }
    }
}
