<?php

namespace dokuwiki\plugin\twofactorpasskey\test;

use dokuwiki\plugin\twofactor\Manager;
use dokuwiki\plugin\twofactor\Settings;
use dokuwiki\plugin\twofactorpasskey\Ceremony;
use DokuWikiTest;
use RuntimeException;

/**
 * @group plugin_twofactorpasskey
 * @group plugins
 */
class ProviderTest extends DokuWikiTest
{
    protected $pluginsEnabled = ['attribute', 'twofactor', 'twofactorpasskey', 'twofactorgoogleauth'];
    private Settings $settings;

    public function setUp(): void
    {
        parent::setUp();
        global $INPUT, $conf;
        Manager::destroyInstance();
        $conf['baseurl'] = 'https://wiki.example.test/wiki/';
        $INPUT->server->set('REMOTE_USER', 'testuser');
        $this->settings = new Settings('twofactorpasskey', 'testuser');
        $this->settings->purge();
        if (session_status() === PHP_SESSION_NONE) {
            session_start();
        }
    }

    public function tearDown(): void
    {
        unset($_SESSION[DOKU_COOKIE]['twofactorpasskey']);
        session_write_close();
        Manager::destroyInstance();
        parent::tearDown();
    }

    public function testProviderAndForm(): void
    {
        $manager = Manager::getInstance();
        $providers = $manager->getAllProviders();
        $this->assertArrayHasKey('twofactorgoogleauth', $providers);
        $provider = $providers['twofactorpasskey'];
        $this->assertFalse($provider->isConfigured());
        $this->assertTrue($this->settings->set('account', [
            'credentials' => ['aWQ' => ['id' => 'aWQ']],
            'secret' => 'cookie-secret',
        ]));
        $this->assertTrue($provider->isConfigured());
        $this->assertSame('cookie-secret', $provider->getSecret());
        $html = $manager->getCodeForm('twofactorpasskey')->toHTML();
        $this->assertSame(1, preg_match('/\[passkey:([\w-]+)\]/', $html, $matches));
        $options = json_decode(base64_decode(strtr($matches[1], '-_', '+/')), true)['options'];
        $this->assertSame('wiki.example.test', $options['rpId']);
        $this->assertSame([['type' => 'public-key', 'id' => 'aWQ']], $options['allowCredentials']);
        $this->assertSame('preferred', $options['userVerification']);
        $this->assertFalse($provider->checkCode('123456', false));
        $provider->reset();
        $this->assertTrue($provider->isConfigured(), 'Generic delete must not bypass password confirmation');
        $this->settings->purge();
        $this->assertFalse($provider->isConfigured());
        $this->assertNull($provider->getSecret());
    }

    public function testMissingCsrfTokenIsRejectedBeforeVerification(): void
    {
        global $INPUT;
        $provider = Manager::getInstance()->getAllProviders()['twofactorpasskey'];
        $INPUT->server->set('REQUEST_METHOD', 'POST');
        $INPUT->remove('sectok');
        $challenge = $provider->generateCode();
        $this->assertNotEmpty(getSecurityToken());
        $this->assertFalse($provider->checkCode('invalid', false));
        $this->assertSame($challenge, Ceremony::consume('testuser', 'login')['challenge']);
    }

    public function testSingleUseAndPurpose(): void
    {
        $challenge = Ceremony::issue('alice', 'login');
        $reset = Ceremony::issue('alice', 'reset');
        $this->assertNotSame($challenge, $reset);
        $this->assertSame($challenge, Ceremony::consume('alice', 'login')['challenge']);
        $this->expectException(RuntimeException::class);
        Ceremony::consume('alice', 'login');
    }

    public function testWrongUser(): void
    {
        Ceremony::issue('alice', 'create');
        $this->expectException(RuntimeException::class);
        Ceremony::consume('bob', 'create');
    }

    public function testExpired(): void
    {
        Ceremony::issue('alice', 'login');
        $_SESSION[DOKU_COOKIE]['twofactorpasskey']['login']['expires'] = time() - 1;
        $this->expectException(RuntimeException::class);
        Ceremony::consume('alice', 'login');
    }
}
