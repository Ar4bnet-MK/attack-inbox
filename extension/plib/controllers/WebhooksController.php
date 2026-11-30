<?php
/** Attack Inbox Pro — webhooks. */
class WebhooksController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'webhooks');
    }

    public function indexAction()
    {
        $this->view->pageTitle = 'Webhooks — Attack Inbox';
        $this->view->proMessage = Modules_AttackInbox_License::requireProMessage();
        $this->view->flash = null;
        $file = pm_Context::getVarDir() . '/data/webhooks.json';
        $cfg = ['enabled' => false, 'url' => ''];
        if (is_file($file)) {
            $j = json_decode((string)file_get_contents($file), true);
            if (is_array($j)) {
                $cfg = array_merge($cfg, $j);
            }
        }

        if ($this->getRequest()->isPost() && Modules_AttackInbox_License::isPro()) {
            $url = trim((string)$this->_getParam('url', ''));
            $en = $this->_getParam('enabled') ? '1' : '0';
            $channel = trim((string)$this->_getParam('channel', 'generic'));
            $token = trim((string)$this->_getParam('token', ''));
            $chatId = trim((string)$this->_getParam('chat_id', ''));
            $dedupe = (int)$this->_getParam('dedupe_seconds', 300);
            $args = [
                'webhook-save',
                '--url', $url,
                '--enabled', $en,
                '--channel', $channel,
                '--dedupe-seconds', (string)max(60, min(86400, $dedupe)),
            ];
            if ($token !== '') {
                $args[] = '--token';
                $args[] = $token;
            }
            if ($chatId !== '') {
                $args[] = '--chat-id';
                $args[] = $chatId;
            }
            Modules_AttackInbox_Helper::run($args);
            if ($this->_getParam('test')) {
                $t = Modules_AttackInbox_Helper::run(['webhook-test']);
                $this->view->flash = $t['ok'] ? 'Webhook test sent.' : ('Test failed: ' . substr((string)$t['raw'], 0, 160));
            } else {
                $this->view->flash = 'Webhook saved.';
            }
            if (is_file($file)) {
                $j = json_decode((string)file_get_contents($file), true);
                if (is_array($j)) {
                    $cfg = array_merge($cfg, $j);
                }
            }
        }
        $this->view->cfg = $cfg;
    }
}
