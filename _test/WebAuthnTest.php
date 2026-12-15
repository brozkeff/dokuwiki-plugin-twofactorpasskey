<?php

declare(strict_types=1);

namespace dokuwiki\plugin\twofactorpasskey\test;

use dokuwiki\plugin\twofactorpasskey\WebAuthn;
use DokuWikiTest;
use InvalidArgumentException;
use lbuchs\WebAuthn\WebAuthnException;
use OpenSSLAsymmetricKey;

/**
 * @group plugin_twofactorpasskey
 * @group plugins
 */
class WebAuthnTest extends DokuWikiTest
{
    private const ORIGIN = 'https://wiki.example.test:8443';
    private const RP_ID = 'wiki.example.test';

    private WebAuthn $webauthn;
    private string $challenge;
    private string $handle;
    private string $id;
    private OpenSSLAsymmetricKey $key;

    public function setUp(): void
    {
        parent::setUp();
        $this->webauthn = new WebAuthn(self::ORIGIN);
        $this->challenge = self::encode(random_bytes(32));
        $this->handle = self::encode(random_bytes(32));
        $this->id = random_bytes(32);
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);
        $this->key = $key;
    }

    public function testTouchOnlyCredentialAndMonotonicCounter(): void
    {
        $registration = $this->registration(0x41, 5);
        $credential = $this->webauthn->register($registration, $this->challenge, $this->handle);
        self::assertSame(self::encode($this->id), WebAuthn::credentialId($registration));
        self::assertSame(self::encode($this->id), $credential['id']);
        self::assertSame($this->handle, $credential['handle']);
        self::assertSame(-7, $credential['alg']);
        self::assertSame(0x41, $credential['flags']);
        self::assertSame(5, $credential['counter']);

        $assertion = $this->assertion(0x01, 6);
        $credential = $this->webauthn->verify($assertion, $this->challenge, $credential);
        self::assertSame(6, $credential['counter']);
        self::assertSame(0x01, $credential['flags']);

        $this->expectException(WebAuthnException::class);
        $this->expectExceptionCode(WebAuthnException::SIGNATURE_COUNTER);
        $this->webauthn->verify($assertion, $this->challenge, $credential);
    }

    public function testSyncedCredentialWithNoCounterAndMatchingHandle(): void
    {
        $credential = $this->webauthn->register($this->registration(0x4d), $this->challenge, $this->handle);
        $assertion = $this->assertion(0x1d, 0, ['userHandle' => $this->handle]);
        $credential = $this->webauthn->verify($assertion, $this->challenge, $credential);
        self::assertSame(0, $credential['counter']);
        self::assertSame(0x1d, $credential['flags']);
    }

    public function testSyncedCredentialRetainsHighestCounter(): void
    {
        $credential = $this->webauthn->register($this->registration(0x49, 5), $this->challenge, $this->handle);
        $firstCopy = $this->webauthn->verify($this->assertion(0x19, 3), $this->challenge, $credential);
        $secondCopy = $this->webauthn->verify($this->assertion(0x19, 8), $this->challenge, $firstCopy);
        self::assertSame(5, $firstCopy['counter']);
        self::assertSame(8, $secondCopy['counter']);
    }

    public function testAcceptsAnUnsolicitedCredProtectExtension(): void
    {
        $registration = $this->registration(0xc1, extensions: "\xa1\x6bcredProtect\x02");
        $credential = $this->webauthn->register($registration, $this->challenge, $this->handle);
        self::assertSame(0xc1, $credential['flags']);
    }

    /** @dataProvider invalidRegistrationInputs */
    public function testRejectsInvalidRegistration(int $flags, int $coseAlgorithm, array $client, array $envelope): void
    {
        $registration = $this->registration($flags, 0, $coseAlgorithm, $client, $envelope);
        $this->expectException(InvalidArgumentException::class);
        $this->webauthn->register($registration, $this->challenge, $this->handle);
    }

    public static function invalidRegistrationInputs(): array
    {
        return [
            'no user presence' => [0x44, -7, [], []],
            'no attested data flag' => [0x01, -7, [], []],
            'invalid backup state' => [0x51, -7, [], []],
            'unsupported COSE algorithm' => [0x41, -8, [], []],
            'cross-origin frame' => [0x41, -7, ['crossOrigin' => true], []],
            'present token binding' => [
                0x41,
                -7,
                ['tokenBinding' => ['status' => 'present', 'id' => 'YQ']],
                [],
            ],
            'wrong port' => [0x41, -7, ['origin' => 'https://wiki.example.test'], []],
            'wrong host' => [0x41, -7, ['origin' => 'https://sub.wiki.example.test:8443'], []],
            'padded id' => [0x41, -7, [], ['id' => 'YQ=', 'rawId' => 'YQ=']],
            'noncanonical id' => [0x41, -7, [], ['id' => 'YR', 'rawId' => 'YR']],
            'different attested id' => [0x41, -7, [], ['id' => 'YQ', 'rawId' => 'YQ']],
            'id and rawId differ' => [0x41, -7, [], ['id' => 'YQ']],
        ];
    }

    /** @dataProvider invalidAssertionInputs */
    public function testRejectsInvalidAssertion(int $flags, array $client, array $response, array $envelope): void
    {
        $credential = $this->webauthn->register($this->registration(), $this->challenge, $this->handle);
        $assertion = $this->assertion($flags, 0, $response, $client, $envelope);
        $this->expectException(InvalidArgumentException::class);
        $this->webauthn->verify($assertion, $this->challenge, $credential);
    }

    public static function invalidAssertionInputs(): array
    {
        return [
            'other owner' => [0x01, [], ['userHandle' => 'YQ'], []],
            'other credential' => [0x01, [], [], ['id' => 'YQ', 'rawId' => 'YQ']],
            'no user presence' => [0x04, [], [], []],
            'unexpected attestation flag' => [0x41, [], [], []],
            'changed backup eligibility' => [0x09, [], [], []],
            'missing extension data' => [0x81, [], [], []],
            'wrong challenge' => [0x01, ['challenge' => 'YQ'], [], []],
            'wrong type' => [0x01, ['type' => 'webauthn.create'], [], []],
            'unexpected top origin' => [0x01, ['topOrigin' => self::ORIGIN], [], []],
            'present token binding' => [
                0x01,
                ['tokenBinding' => ['status' => 'present', 'id' => 'YQ']],
                [],
                [],
            ],
        ];
    }

    public function testRejectsAssertionSignedForAnotherRp(): void
    {
        $credential = $this->webauthn->register($this->registration(), $this->challenge, $this->handle);
        $assertion = $this->assertion(rpId: 'other.example.test');

        $this->expectException(WebAuthnException::class);
        $this->expectExceptionCode(WebAuthnException::INVALID_RELYING_PARTY);
        $this->webauthn->verify($assertion, $this->challenge, $credential);
    }

    public function testRejectsInvalidSignature(): void
    {
        $credential = $this->webauthn->register($this->registration(), $this->challenge, $this->handle);
        $assertion = $this->assertion(response: ['signature' => self::encode('invalid signature')]);

        $this->expectException(WebAuthnException::class);
        $this->expectExceptionCode(WebAuthnException::INVALID_SIGNATURE);
        $this->webauthn->verify($assertion, $this->challenge, $credential);
    }

    private function registration(
        int $flags = 0x41,
        int $counter = 0,
        int $algorithm = -7,
        array $client = [],
        array $envelope = [],
        string $extensions = '',
    ): string {
        $ec = openssl_pkey_get_details($this->key)['ec'];
        $cose = "\xa5\x01\x02\x03" . chr(-1 - $algorithm + 0x20) . "\x20\x01"
            . "\x21\x58\x20" . str_pad($ec['x'], 32, "\0", STR_PAD_LEFT)
            . "\x22\x58\x20" . str_pad($ec['y'], 32, "\0", STR_PAD_LEFT);
        $authenticatorData = hash('sha256', self::RP_ID, true) . chr($flags) . pack('N', $counter)
            . str_repeat("\0", 16) . pack('n', strlen($this->id)) . $this->id . $cose . $extensions;
        $attestationObject = "\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58"
            . chr(strlen($authenticatorData)) . $authenticatorData;
        return $this->credentialJson([
            'clientDataJSON' => self::encode($this->clientData('webauthn.create', $client)),
            'attestationObject' => self::encode($attestationObject),
            'authenticatorData' => self::encode($authenticatorData),
            'publicKeyAlgorithm' => -7,
        ], $envelope);
    }

    private function assertion(
        int $flags = 0x01,
        int $counter = 0,
        array $response = [],
        array $client = [],
        array $envelope = [],
        string $rpId = self::RP_ID,
    ): string {
        $clientData = $this->clientData('webauthn.get', $client);
        $authenticatorData = hash('sha256', $rpId, true) . chr($flags) . pack('N', $counter);
        $signed = $authenticatorData . hash('sha256', $clientData, true);
        self::assertTrue(openssl_sign($signed, $signature, $this->key, OPENSSL_ALGO_SHA256));
        return $this->credentialJson($response + [
            'clientDataJSON' => self::encode($clientData),
            'authenticatorData' => self::encode($authenticatorData),
            'signature' => self::encode($signature),
            'userHandle' => null,
        ], $envelope);
    }

    private function credentialJson(array $response, array $envelope): string
    {
        return json_encode($envelope + [
            'id' => self::encode($this->id),
            'rawId' => self::encode($this->id),
            'type' => 'public-key',
            'response' => $response,
        ], JSON_THROW_ON_ERROR);
    }

    private function clientData(string $type, array $client): string
    {
        return json_encode($client + [
            'type' => $type,
            'origin' => self::ORIGIN,
            'challenge' => $this->challenge,
            'crossOrigin' => false,
        ], JSON_THROW_ON_ERROR);
    }

    private static function encode(string $binary): string
    {
        return rtrim(strtr(base64_encode($binary), '+/', '-_'), '=');
    }
}
