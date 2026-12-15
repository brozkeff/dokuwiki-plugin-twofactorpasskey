<?php

namespace dokuwiki\plugin\twofactorpasskey;

use RuntimeException;

/** Keep only the most recent request per operation in the locked wiki session. */
final class Ceremony
{
    public static function encode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    public static function issue(string $user, string $purpose, string $handle = ''): string
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            throw new RuntimeException();
        }
        $challenge = self::encode(random_bytes(32));
        $_SESSION[DOKU_COOKIE]['twofactorpasskey'][$purpose] = [
            'user' => $user,
            'challenge' => $challenge,
            'handle' => $handle,
            'expires' => time() + 300,
        ];
        return $challenge;
    }

    public static function consume(string $user, string $purpose): array
    {
        $request = $_SESSION[DOKU_COOKIE]['twofactorpasskey'][$purpose] ?? null;
        unset($_SESSION[DOKU_COOKIE]['twofactorpasskey'][$purpose]);
        if (
            session_status() !== PHP_SESSION_ACTIVE || !$request ||
            $request['user'] !== $user || $request['expires'] <= time()
        ) {
            throw new RuntimeException();
        }
        return $request;
    }
}
