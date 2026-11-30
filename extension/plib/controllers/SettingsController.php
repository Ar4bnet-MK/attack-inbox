<?php
/**
 * Attack Inbox by MK — Settings + plan + locked vendor brand.
 */
class SettingsController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';

    public function init()
    {
        parent::init();
        Modules_AttackInbox_Ui::boot($this->view, 'settings');
        $this->view->product = 'Attack Inbox';
    }

    public function indexAction()
    {
        Modules_AttackInbox_Ui::loadBrand($this->view);
        $this->view->pageTitle = $this->lmsg('pageTitleSettings');
        $this->view->version = '0.4.6';
        $this->view->status = [];
        $this->view->statusJson = '{}';
        $this->view->error = null;
        $this->view->flash = null;
        $this->view->features = Modules_AttackInbox_Plan::features();
        $this->view->licenseNote = 'Licenses are issued by Plesk Key Administrator and attached to this server\'s main Plesk key. No private key server is required for MK. Use Tools & Settings → License Information → Retrieve Keys after purchase.';
        $this->view->brandLocked = true;
        $this->view->brandLockNote = 'Vendor label is locked: product “Attack Inbox”, vendor “MK”, and the protected-by badge cannot be removed.';

        if ($this->getRequest()->isPost() && Modules_AttackInbox_License::isPro()) {
            // Helper enforces MK lock; only optional display alias is accepted
            $display = trim((string)$this->_getParam('display_name', ''));
            Modules_AttackInbox_Helper::run([
                'brand-save',
                '--product', $display !== '' ? $display : 'Attack Inbox',
                '--vendor', 'MK',
                '--badge', '1',
            ]);
            $this->view->flash = 'Brand saved (MK vendor label remains locked).';
            Modules_AttackInbox_Ui::loadBrand($this->view);
        }

        $res = Modules_AttackInbox_Helper::run(['status']);
        if ($res['ok'] && is_array($res['json'])) {
            $this->view->status = $res['json'];
            $this->view->statusJson = json_encode($res['json'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        } elseif (!$res['ok']) {
            $this->view->error = substr((string)$res['raw'], 0, 300);
        }
    }
}
