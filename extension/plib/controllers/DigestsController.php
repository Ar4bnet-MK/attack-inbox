<?php
/**
 * Attack Inbox Pro — Email digests (Telegram/WhatsApp deferred).
 */
class DigestsController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'digests');
    }

    public function indexAction()
    {
        $this->view->pageTitle = 'Digests — Attack Inbox';
        $this->view->proMessage = Modules_AttackInbox_License::requireProMessage();
        $cfgFile = pm_Context::getVarDir() . '/data/digests.json';
        $cfg = [
            'email_enabled' => false,
            'email_to' => '',
            'schedule' => 'daily',
            'last_sent' => null,
        ];
        if (is_file($cfgFile)) {
            $j = json_decode((string)file_get_contents($cfgFile), true);
            if (is_array($j)) {
                $cfg = array_merge($cfg, $j);
            }
        }

        if ($this->getRequest()->isPost() && Modules_AttackInbox_License::isPro()) {
            $act = trim((string)$this->_getParam('act', 'save'));
            if ($act === 'send_now') {
                $res = Modules_AttackInbox_Helper::run(['digest-run', '--force']);
                $this->view->flash = !empty($res['ok'])
                    ? 'Digest email sent (or skipped if quiet hours / misconfigured).'
                    : ('Digest failed: ' . substr((string)$res['raw'], 0, 200));
            } else {
                $cfg['email_enabled'] = (bool)$this->_getParam('email_enabled');
                $cfg['email_to'] = trim((string)$this->_getParam('email_to', ''));
                $sched = trim((string)$this->_getParam('schedule', 'daily'));
                $cfg['schedule'] = in_array($sched, ['hourly', 'daily', 'weekly'], true) ? $sched : 'daily';
                // keep any legacy keys but do not activate TG/WA
                $cfg['telegram_enabled'] = false;
                $cfg['whatsapp_enabled'] = false;
                @file_put_contents($cfgFile, json_encode($cfg, JSON_PRETTY_PRINT));
                $this->view->flash = 'Email digest settings saved. Cron sends on schedule (every 15m check).';
            }
            // reload
            if (is_file($cfgFile)) {
                $j = json_decode((string)file_get_contents($cfgFile), true);
                if (is_array($j)) {
                    $cfg = array_merge($cfg, $j);
                }
            }
        }

        $this->view->cfg = $cfg;
    }
}
