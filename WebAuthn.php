<?php

declare(strict_types=1);

namespace dokuwiki\plugin\twofactorpasskey;

use InvalidArgumentException;
use lbuchs\WebAuthn\Binary\ByteBuffer;
use lbuchs\WebAuthn\CBOR\CborDecoder;
use lbuchs\WebAuthn\WebAuthn as Library;
use RuntimeException;
use stdClass;

final class WebAuthn
{
    public const ALGORITHM = -7;
    public const ALGORITHMS = [self::ALGORITHM];

    private const MAX_CREDENTIAL_ID = 1023;
    private const USER_PRESENT = 0x01;
    private const BACKUP_ELIGIBLE = 0x08;
    private const BACKED_UP = 0x10;
    private const ATTESTED_DATA = 0x40;
    private const EXTENSION_DATA = 0x80;

    private readonly string $rpId;

    public function __construct(private readonly string $origin)
    {
        $parts = parse_url($origin);
        $host = $parts['host'] ?? '';
        $scheme = $parts['scheme'] ?? '';
        $port = $parts['port'] ?? null;
        $explicitPort = $port === null ? '' : ':' . $port;

        if (
            !filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)
            || filter_var($host, FILTER_VALIDATE_IP)
            || $host !== strtolower($host)
            || str_ends_with($host, '.')
            || ($scheme !== 'https' && !($scheme === 'http' && $host === 'localhost'))
            || $port === 0 || ($scheme === 'https' && $port === 443) || ($scheme === 'http' && $port === 80)
            || $origin !== $scheme . '://' . $host . $explicitPort
        ) {
            throw new InvalidArgumentException('Invalid WebAuthn origin');
        }

        $this->rpId = $host;
    }

    public static function credentialId(string $json): string
    {
        return self::readCredential($json)->id;
    }

    /** @return array{id: string, handle: string, key: string, counter: int, alg: int, flags: int} */
    public function register(string $json, string $challenge, string $handle): array
    {
        $credential = self::readCredential($json);
        $response = $credential->response;
        $challengeBytes = self::decodeChallenge($challenge);
        $clientData = $this->readClientData($response, $challenge, 'webauthn.create');
        self::decode($handle, 64);
        $attestation = self::decode($response->attestationObject ?? null, 8192);

        $library = $this->library();
        $object = CborDecoder::decode($attestation);
        if (
            !is_array($object) || count($object) !== 3 || ($object['fmt'] ?? null) !== 'none'
            || ($object['attStmt'] ?? null) !== [] || !(($object['authData'] ?? null) instanceof ByteBuffer)
        ) {
            throw new InvalidArgumentException('Invalid WebAuthn attestation');
        }
        $authenticatorData = $object['authData']->getBinaryString();
        $flags = self::readFlags($authenticatorData, true);

        // Check the COSE algorithm in authenticator data before handing the key to the library.
        $idLength = unpack('n', substr($authenticatorData, 53, 2))[1];
        $keyOffset = 55 + $idLength;
        if ($idLength === 0 || $idLength > self::MAX_CREDENTIAL_ID || $keyOffset >= strlen($authenticatorData)) {
            throw new InvalidArgumentException('Invalid attested credential ID');
        }
        $cose = CborDecoder::decodeInPlace($authenticatorData, $keyOffset, $extensionsOffset);
        if (
            !is_array($cose) || ($cose[1] ?? null) !== 2 || ($cose[3] ?? null) !== self::ALGORITHM
            || ($cose[-1] ?? null) !== 1 || !(($cose[-2] ?? null) instanceof ByteBuffer)
            || !(($cose[-3] ?? null) instanceof ByteBuffer) || $cose[-2]->getLength() !== 32
            || $cose[-3]->getLength() !== 32
            || (property_exists($response, 'publicKeyAlgorithm') && $response->publicKeyAlgorithm !== self::ALGORITHM)
        ) {
            throw new InvalidArgumentException('Invalid WebAuthn public key algorithm');
        }
        self::validateExtensions($authenticatorData, $flags, $extensionsOffset);
        if (
            property_exists($response, 'authenticatorData')
            && self::decode($response->authenticatorData, 8192) !== $authenticatorData
        ) {
            throw new InvalidArgumentException('Inconsistent WebAuthn authenticator data');
        }

        $result = $library->processCreate($clientData, $attestation, $challengeBytes);
        if (!hash_equals(self::encode($result->credentialId), $credential->id)) {
            throw new InvalidArgumentException('Inconsistent WebAuthn credential ID');
        }
        self::requireEs256Key($result->credentialPublicKey);

        return [
            'id' => $credential->id,
            'handle' => $handle,
            'key' => $result->credentialPublicKey,
            'counter' => $result->signatureCounter ?? 0,
            'alg' => self::ALGORITHM,
            'flags' => $flags,
        ];
    }

    /**
     * The caller supplies the credential record belonging to the pending account.
     *
     * @param array{id: string, handle: string, key: string, counter: int, alg: int, flags: int} $credential
     * @return array{id: string, handle: string, key: string, counter: int, alg: int, flags: int}
     */
    public function verify(string $json, string $challenge, array $credential): array
    {
        $assertion = self::readCredential($json);
        $response = $assertion->response;
        $challengeBytes = self::decodeChallenge($challenge);
        $clientData = $this->readClientData($response, $challenge, 'webauthn.get');
        $authenticatorData = self::decode($response->authenticatorData ?? null, 8192);
        $signature = self::decode($response->signature ?? null, 72);
        $flags = self::readFlags($authenticatorData, false);
        self::validateExtensions($authenticatorData, $flags, 37);

        $id = $credential['id'] ?? null;
        $handle = $credential['handle'] ?? null;
        $key = $credential['key'] ?? null;
        $previousCounter = $credential['counter'] ?? null;
        $previousFlags = $credential['flags'] ?? null;
        if (
            !is_string($id) || !hash_equals($id, $assertion->id) || !is_string($key)
            || ($credential['alg'] ?? null) !== self::ALGORITHM
            || !is_int($previousCounter) || $previousCounter < 0 || $previousCounter > 0xffffffff
            || !is_int($previousFlags) || $previousFlags < 0 || $previousFlags > 0xff
            || (($previousFlags ^ $flags) & self::BACKUP_ELIGIBLE) !== 0
        ) {
            throw new InvalidArgumentException('Invalid WebAuthn credential');
        }
        $owner = self::decode($handle, 64);
        if (isset($response->userHandle) && !hash_equals($owner, self::decode($response->userHandle, 64))) {
            throw new InvalidArgumentException('Invalid WebAuthn user handle');
        }
        self::requireEs256Key($key);

        $library = $this->library();
        // The copies of a backup-eligible credential may maintain independent counters.
        $counterToVerify = ($flags & self::BACKUP_ELIGIBLE) === 0 ? $previousCounter : null;
        $library->processGet($clientData, $authenticatorData, $signature, $key, $challengeBytes, $counterToVerify);
        $credential['counter'] = max($previousCounter, $library->getSignatureCounter() ?? 0);
        $credential['flags'] = $flags;
        return $credential;
    }

    private function library(): Library
    {
        if (!class_exists(Library::class, false)) {
            $autoload = __DIR__ . '/vendor/autoload.php';
            if (!is_file($autoload)) {
                throw new RuntimeException('Missing WebAuthn dependency. Run composer install in the plugin.');
            }
            require_once $autoload;
        }
        return new Library('DokuWiki', $this->rpId, ['none']);
    }

    private static function readCredential(string $json): stdClass
    {
        if (strlen($json) > 32768) {
            throw new InvalidArgumentException('WebAuthn response is too large');
        }
        $credential = self::decodeObject($json);
        if (
            ($credential->type ?? null) !== 'public-key' || !(($credential->response ?? null) instanceof stdClass)
            || !is_string($credential->id ?? null) || ($credential->rawId ?? null) !== $credential->id
        ) {
            throw new InvalidArgumentException('Invalid WebAuthn response');
        }
        self::decode($credential->id, self::MAX_CREDENTIAL_ID);
        return $credential;
    }

    private function readClientData(stdClass $response, string $challenge, string $type): string
    {
        $data = self::decode($response->clientDataJSON ?? null, 4096);
        $client = self::decodeObject($data);
        if (
            ($client->type ?? null) !== $type || ($client->origin ?? null) !== $this->origin
            || !is_string($client->challenge ?? null) || !hash_equals($challenge, $client->challenge)
            || (property_exists($client, 'crossOrigin') && $client->crossOrigin !== false)
            || property_exists($client, 'topOrigin')
            || (
                property_exists($client, 'tokenBinding')
                && (!($client->tokenBinding instanceof stdClass)
                    || ($client->tokenBinding->status ?? null) !== 'supported')
            )
        ) {
            throw new InvalidArgumentException('Invalid WebAuthn client data');
        }
        return $data;
    }

    private static function readFlags(string $authenticatorData, bool $registration): int
    {
        if (strlen($authenticatorData) < ($registration ? 56 : 37)) {
            throw new InvalidArgumentException('Invalid WebAuthn authenticator data');
        }
        $flags = ord($authenticatorData[32]);
        if (
            ($flags & self::USER_PRESENT) === 0
            || (($flags & self::ATTESTED_DATA) !== 0) !== $registration
            || (($flags & self::BACKED_UP) !== 0 && ($flags & self::BACKUP_ELIGIBLE) === 0)
        ) {
            throw new InvalidArgumentException('Invalid WebAuthn authenticator flags');
        }
        return $flags;
    }

    private static function validateExtensions(string $authenticatorData, int $flags, int $offset): void
    {
        $data = substr($authenticatorData, $offset);
        if (($flags & self::EXTENSION_DATA) === 0) {
            if ($data !== '') {
                throw new InvalidArgumentException('Unexpected trailing WebAuthn authenticator data');
            }
            return;
        }

        if ($data === '' || (ord($data[0]) >> 5) !== CborDecoder::CBOR_MAJOR_MAP) {
            throw new InvalidArgumentException('Invalid WebAuthn authenticator extensions');
        }
        $extensions = CborDecoder::decode($data);
        foreach (array_keys($extensions) as $identifier) {
            if (!is_string($identifier)) {
                throw new InvalidArgumentException('Invalid WebAuthn authenticator extension identifier');
            }
        }
    }

    private static function requireEs256Key(string $pem): void
    {
        $key = openssl_pkey_get_public($pem);
        $details = $key === false ? false : openssl_pkey_get_details($key);
        if (
            ($details['type'] ?? null) !== OPENSSL_KEYTYPE_EC ||
            ($details['ec']['curve_name'] ?? null) !== 'prime256v1'
        ) {
            throw new InvalidArgumentException('Invalid WebAuthn ES256 key');
        }
    }

    private static function decodeObject(string $json): stdClass
    {
        $object = json_decode($json, false, 16, JSON_THROW_ON_ERROR);
        if (!$object instanceof stdClass) {
            throw new InvalidArgumentException('Invalid WebAuthn JSON object');
        }
        return $object;
    }

    private static function decode(mixed $value, int $maxBytes): string
    {
        if (
            !is_string($value) || strlen($value) > intdiv($maxBytes * 4 + 2, 3)
            || preg_match('/\A[A-Za-z0-9_-]+\z/', $value) !== 1
        ) {
            throw new InvalidArgumentException('Invalid WebAuthn base64url field');
        }
        $decoded = base64_decode(strtr($value, '-_', '+/'), true);
        if ($decoded === false || self::encode($decoded) !== $value) {
            throw new InvalidArgumentException('Invalid WebAuthn base64url field');
        }
        return $decoded;
    }

    private static function decodeChallenge(string $challenge): string
    {
        $decoded = self::decode($challenge, 64);
        if (strlen($decoded) < 16) {
            throw new InvalidArgumentException('Invalid WebAuthn challenge length');
        }
        return $decoded;
    }

    private static function encode(string $binary): string
    {
        return rtrim(strtr(base64_encode($binary), '+/', '-_'), '=');
    }
}
