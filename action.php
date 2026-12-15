<?php // phpcs:ignore PSR1.Files.SideEffects.FoundWithSymbols -- Optional parent plugin guard.

use dokuwiki\Extension\Event;
use dokuwiki\Extension\EventHandler;
use dokuwiki\Form\Form;
use dokuwiki\plugin\twofactor\Manager;
use dokuwiki\plugin\twofactor\Provider;
use dokuwiki\plugin\twofactorpasskey\Ceremony;
use dokuwiki\plugin\twofactorpasskey\WebAuthn;
use dokuwiki\Utf8\PhpString;

if (!class_exists(Provider::class)) {
    return;
}

/** WebAuthn second factor. The parent owns login state, cookies and attempt limits. */
// phpcs:ignore PSR1.Classes.ClassDeclaration, Squiz.Classes.ValidClassName -- Mort's action plugin loader.
class action_plugin_twofactorpasskey extends Provider
{
    private string $purpose = 'login';
    private bool $openedSession = false;
    /** @var resource|null Held through the request because Attribute caches reads until shutdown. */
    private $accountLock;

    public function register(EventHandler $controller)
    {
        parent::register($controller);
        $controller->register_hook(
            'ACTION_ACT_PREPROCESS',
            'BEFORE',
            $this,
            'begin',
            null,
            Manager::EVENT_PRIORITY - 2
        );
        $controller->register_hook('ACTION_ACT_PREPROCESS', 'BEFORE', $this, 'manage', null, -10);
        $controller->register_hook('TPL_ACT_UNKNOWN', 'AFTER', $this, 'showManagement');
    }

    /** Mort closes its session before dispatch. Reopen before the parent verifies or renders a challenge. */
    public function begin(Event $event): void
    {
        global $INPUT, $auth, $conf;
        $this->purpose = $event->data === 'resendpwd' ? 'reset' : 'login';
        if (
            ($this->purpose === 'reset' || $INPUT->server->has('REMOTE_USER')) &&
            session_status() === PHP_SESSION_NONE && session_id() !== ''
        ) {
            $this->openedSession = session_start();
        }
        // Serialize read-modify-write operations, including the parent's administrator reset.
        $post = $INPUT->post;
        $user = $INPUT->server->str('REMOTE_USER');
        if ($event->data === 'admin' && $INPUT->str('page') === 'twofactor' && $INPUT->has('reset')) {
            $user = $INPUT->extract('reset')->str('reset');
        } elseif ($post->has('2fa_code') && $post->str('2fa_provider') === $this->getProviderID()) {
            if ($this->purpose === 'reset') {
                $user = $post->str('login');
            }
        } elseif (!$post->has('passkey_manage') && !$post->has('passkey_response')) {
            return;
        }
        if ($user !== '' && $auth && !$this->accountLock) {
            // Bounded lock files even for anonymous password reset requests.
            $stripe = substr(hash('sha256', trim($auth->cleanUser($user))), 0, 2);
            $this->accountLock = fopen($conf['lockdir'] . '/passkey-' . $stripe . '.lock', 'c');
            if (!$this->accountLock || !flock($this->accountLock, LOCK_EX)) {
                throw new RuntimeException('Cannot lock passkey storage');
            }
        }
    }

    public function isConfigured()
    {
        return !empty($this->credentials());
    }

    private function credentials(): array
    {
        return $this->settings->get('account', [])['credentials'] ?? [];
    }

    public function getSecret()
    {
        return $this->settings->get('account', [])['secret'] ?? null;
    }

    private function save(array $credentials, bool $rotate): void
    {
        $secret = $rotate ? null : $this->getSecret();
        $account = [
            'credentials' => $credentials,
            'secret' => $secret ?? bin2hex(random_bytes(32)),
        ];
        if (!$this->settings->set('account', $account)) {
            throw new RuntimeException();
        }
    }

    public function getLabel()
    {
        return $this->getLang('label');
    }

    /** The generic provider delete button lacks a password. Admin resets purge Settings directly. */
    public function reset()
    {
        if ($this->isConfigured()) {
            msg($this->getLang('manage'), -1);
        }
    }

    private function origin(): string
    {
        global $conf;
        $url = parse_url($conf['baseurl'] ?? '');
        $scheme = strtolower($url['scheme'] ?? '');
        $host = strtolower($url['host'] ?? '');
        if (!$host || ($scheme !== 'https' && !($scheme === 'http' && $host === 'localhost'))) {
            throw new RuntimeException($this->getLang('origin'));
        }
        $port = $url['port'] ?? null;
        return "$scheme://$host" . ($port && $port !== ($scheme === 'https' ? 443 : 80) ? ":$port" : '');
    }

    private function descriptors(): array
    {
        return array_map(
            static fn($id) => ['type' => 'public-key', 'id' => $id],
            array_column($this->credentials(), 'id')
        );
    }

    private function payload(array $options, string $button): string
    {
        return Ceremony::encode(json_encode([
            'options' => $options,
            'button' => $this->getLang($button),
            'error' => $this->getLang('error'),
            'unsupported' => $this->getLang('unsupported'),
        ], JSON_THROW_ON_ERROR));
    }

    public function generateCode()
    {
        return Ceremony::issue($this->settings->getUser(), $this->purpose);
    }

    /** The parent escapes this message and always adds an OTP field. JS adapts only our form. */
    public function transmitMessage($code)
    {
        $payload = $this->payload([
            'challenge' => $code,
            'rpId' => parse_url($this->origin(), PHP_URL_HOST),
            'allowCredentials' => $this->descriptors(),
            'userVerification' => 'preferred',
            'timeout' => 120000,
        ], 'login');
        return $this->getLang('instructions') . " [passkey:$payload]";
    }

    public function checkCode($code, $usermessage = true)
    {
        try {
            if (!checkSecurityToken() || ($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
                return false;
            }
            $request = Ceremony::consume($this->settings->getUser(), $this->purpose);
            $credentials = $this->credentials();
            $id = WebAuthn::credentialId($code);
            if (!isset($credentials[$id])) {
                throw new RuntimeException();
            }
            $verified = (new WebAuthn($this->origin()))->verify($code, $request['challenge'], $credentials[$id]);
            if ($verified !== $credentials[$id]) {
                $credentials[$id] = $verified;
                $this->save($credentials, false);
            }
            return true;
        } catch (Throwable $e) {
            if ($usermessage) {
                msg($this->getLang('error'), -1);
            }
            return false;
        }
    }

    private function passwordInput(Form $form): void
    {
        $field = $form->addPasswordInput('passkey_password', $this->getLang('password'));
        $field->useInput(false);
        $field->attr('autocomplete', 'current-password');
    }

    public function renderProfileForm(Form $form)
    {
        $payload = $this->payload([], 'create');
        $form->addHTML('<p data-passkey-create="' . $payload . '">' . hsc($this->getLang('instructions')) . '</p>');
        $form->setHiddenField('passkey_response', '');
        $this->passwordInput($form);
        // A one-row note after the password avoids the usual username/password field pairing.
        $label = $form->addTextarea('credential_label', $this->getLang('name'));
        $label->useInput(false);
        $label->attr('rows', '1')->attr('maxlength', '80')->attr('autocomplete', 'off');
        $label->attr('data-protonpass-ignore', 'true');
        return $form;
    }

    private function creationOptions(): array
    {
        global $conf;
        $host = parse_url($this->origin(), PHP_URL_HOST);
        $user = $this->getUserData();
        $credentials = $this->credentials();
        $handle = $credentials ? reset($credentials)['handle'] : Ceremony::encode(random_bytes(32));
        return [
            'challenge' => Ceremony::issue($user['user'], 'create', $handle),
            'rp' => ['id' => $host, 'name' => $conf['title']],
            'user' => ['id' => $handle, 'name' => $user['user'], 'displayName' => $user['name'] ?: $user['user']],
            'pubKeyCredParams' => array_map(
                static fn(int $alg) => ['type' => 'public-key', 'alg' => $alg],
                WebAuthn::ALGORITHMS
            ),
            'excludeCredentials' => $this->descriptors(),
            'authenticatorSelection' => ['residentKey' => 'preferred', 'userVerification' => 'preferred'],
            'attestation' => 'none',
            'timeout' => 120000,
        ];
    }

    /** Respond inside the parent's authenticated profile action, before its redirect. */
    private function beginRegistration(): never
    {
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        $error = 'wrongPassword';
        try {
            $this->confirmPassword();
            $error = 'origin';
            $response = ['options' => $this->creationOptions()];
        } catch (Throwable $e) {
            http_response_code(400);
            $response = ['error' => $this->getLang($error)];
        }
        echo json_encode($response, JSON_THROW_ON_ERROR);
        exit;
    }

    private function confirmPassword(): void
    {
        global $auth, $INPUT;
        $user = $this->settings->getUser();
        $password = $_POST['passkey_password'] ?? null;
        if (
            ($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST' || !checkSecurityToken() ||
            !$INPUT->server->str('REMOTE_USER') || $user !== $auth->cleanUser($INPUT->server->str('REMOTE_USER')) ||
            !is_string($password) || $password === '' || !$auth->checkPass($user, $password)
        ) {
            throw new RuntimeException();
        }
    }

    public function handleProfileForm()
    {
        global $INPUT;
        if (!$INPUT->post->has('passkey_response')) {
            return;
        }
        if (!$INPUT->server->str('REMOTE_USER') || !checkSecurityToken()) {
            return;
        }
        $error = 'expired';
        try {
            $request = Ceremony::consume($this->settings->getUser(), 'create');
            $error = 'invalidCredential';
            $credential = (new WebAuthn($this->origin()))->register(
                $INPUT->post->str('passkey_response'),
                $request['challenge'],
                $request['handle']
            );
            $credentials = $this->credentials();
            $name = trim($INPUT->post->str('credential_label'));
            if (isset($credentials[$credential['id']])) {
                msg($this->getLang('duplicate'), -1);
                return;
            }
            $credential['name'] = $name !== ''
                ? PhpString::substr($name, 0, 80)
                : $this->getLabel() . ' ' . (count($credentials) + 1);
            $credentials[$credential['id']] = $credential;
            $error = 'storage';
            // Adding a key preserves the parent's existing verification cookie.
            $this->save($credentials, false);
        } catch (Throwable $e) {
            msg($this->getLang($error), -1);
        }
    }

    /** Runs after the parent's login gate and before the profile handler. */
    public function manage(Event $event): void
    {
        global $INPUT, $ID;
        if ($event->data !== 'twofactor_profile') {
            if ($this->openedSession && !in_array($event->data, ['twofactor_login', 'resendpwd'], true)) {
                session_write_close();
            }
            return;
        }
        if ($INPUT->post->has('passkey_begin') && Manager::getInstance()->isReady()) {
            Manager::getInstance()->getAllProviders(); // Initialize the provider for the current user.
            $this->beginRegistration();
        }
        if (!$INPUT->post->has('passkey_manage') || !$this->active()) {
            return;
        }
        try {
            if ($INPUT->post->has('passkey_remove')) {
                $this->confirmPassword();
                $credentials = $this->credentials();
                $id = $INPUT->post->str('passkey_remove');
                if (!isset($credentials[$id])) {
                    throw new RuntimeException();
                }
                unset($credentials[$id]);
                $this->save($credentials, true);
                Manager::getInstance()->getUserDefaultProvider();
            } else {
                $this->handleProfileForm();
            }
        } catch (Throwable $e) {
            msg($this->getLang('error'), -1);
        }
        send_redirect(wl($ID, ['do' => 'twofactor_profile'], true, '&'));
    }

    private function active(): bool
    {
        $manager = Manager::getInstance();
        return $manager->isReady() && isset($manager->getUserProviders()[$this->getProviderID()]);
    }

    /** Configured providers no longer receive the parent's setup callbacks. */
    public function showManagement(Event $event): void
    {
        global $INPUT;
        if ($event->data !== 'twofactor_profile' || $INPUT->has('twofactor_setup') || !$this->active()) {
            return;
        }
        $credentials = $this->credentials();
        echo '<section class="plugin_twofactorpasskey"><h2>' . hsc($this->getLabel()) . '</h2>';
        echo '<h3>' . hsc($this->getLang('existing')) . '</h3>';
        echo '<p>' . hsc($this->getLang('keys')) . '</p>';
        foreach ($credentials as $credential) {
            echo '<details><summary>' . hsc($credential['name']) . '</summary>';
            $form = $this->managementForm();
            if (count($credentials) === 1) {
                $form->addHTML('<p>' . hsc($this->getLang('last')) . '</p>');
            }
            $this->passwordInput($form);
            $form->addButton('passkey_remove', $this->getLang('remove'))->attr('value', $credential['id']);
            echo $form->toHTML() . '</details>';
        }
        echo '<h3>' . hsc($this->getLang('addNew')) . '</h3>';
        $form = $this->managementForm();
        $this->renderProfileForm($form);
        $form->addButton('twofactor_submit', $this->getLang('create'))->attr('type', 'submit');
        echo $form->toHTML() . '</section>';
    }

    private function managementForm(): Form
    {
        $form = new Form(['method' => 'post']);
        $form->setHiddenField('do', 'twofactor_profile');
        $form->setHiddenField('passkey_manage', '1');
        return $form;
    }
}
