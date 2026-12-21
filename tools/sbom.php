<?php

declare(strict_types=1);

// Build an SPDX 2.3 inventory for the release, without a network or runtime SBOM dependency.
if (PHP_SAPI !== 'cli') {
    exit(1);
}
chdir(dirname(__DIR__));

$readJson = static function (string $path): array {
    return json_decode(file_get_contents($path), true, 64, JSON_THROW_ON_ERROR);
};

$packageEntry = static function (string $id, string $name, string $version, string $license, string $url): array {
    return [
        'SPDXID' => 'SPDXRef-' . $id,
        'name' => $name,
        'versionInfo' => $version,
        'downloadLocation' => $url,
        'filesAnalyzed' => false,
        'licenseDeclared' => $license,
        'licenseConcluded' => $license,
        'copyrightText' => 'NOASSERTION',
    ];
};

$root = $readJson('composer.json');
$lock = $readJson('composer.lock');
$installed = $readJson('vendor/composer/installed.json');
$vendors = array_column($installed['packages'], null, 'name');
if ($installed['dev'] || count($vendors) !== count($lock['packages'])) {
    throw new RuntimeException('Run composer install --no-dev before generating the SBOM.');
}
if (!preg_match('/^date\s+(\S+)/m', file_get_contents('plugin.info.txt'), $match)) {
    throw new RuntimeException('Missing plugin version');
}
$version = $match[1];
$releaseTag = $argv[2] ?? '';
$download = 'NOASSERTION';
if ($releaseTag !== '') {
    $download = 'https://github.com/brozkeff/dokuwiki-plugin-twofactorpasskey/releases/download/'
        . rawurlencode($releaseTag) . '/twofactorpasskey.tar.gz';
}
$plugin = $packageEntry('Plugin', 'twofactorpasskey', $version, $root['license'], $download);
$plugin['supplier'] = 'Person: Martin Malec';
$plugin['copyrightText'] = 'Copyright 2026 Martin Malec';
$packages = [$plugin];
$edges = [[
    'spdxElementId' => 'SPDXRef-DOCUMENT',
    'relationshipType' => 'DESCRIBES',
    'relatedSpdxElement' => $plugin['SPDXID'],
]];
$report = ["License review for twofactorpasskey $version", ''];
// Each approval covers one reviewed upstream license notice. Changes require human review.
$approved = [
    'LICENSE' => ['GPL-2.0-only', 'edaef632cbb643e4e7a221717a6c441a4c1a7c918e6e4d56debc3d8739b233f6'],
    'vendor/composer/LICENSE' => ['MIT', '7855ac293067aebe7e51afdd23b9dea54b8be24187dbecc9b9142581c37f596c'],
    'vendor/lbuchs/webauthn/LICENSE' => ['MIT', '2b0936c64a2f78bae10ac2f88361cd7e638fe5f3364ea5e9e633f6945bfd5ecc'],
];
$notices = ['LICENSE' => $root['license'], 'vendor/composer/LICENSE' => 'MIT'];

foreach ($lock['packages'] as $entry) {
    $name = $entry['name'];
    $local = $vendors[$name] ?? [];
    if (
        ($local['version'] ?? null) !== $entry['version'] ||
        ($local['source']['reference'] ?? null) !== $entry['source']['reference'] ||
        ($local['license'] ?? []) !== ($entry['license'] ?? [])
    ) {
        throw new RuntimeException("Installed package differs from lock: $name");
    }
    $notices["vendor/$name/LICENSE"] = $license = implode(' OR ', $entry['license'] ?? []);
    $item = $packageEntry(
        str_replace('/', '-', $name),
        $name,
        $entry['version'],
        $license,
        $entry['dist']['url']
    );
    $item['sourceInfo'] = $entry['source']['url'] . ' at ' . $entry['source']['reference'];
    if ($name === 'lbuchs/webauthn') {
        $item['copyrightText'] = "Copyright © 2022 Lukas Buchs\n"
            . 'Copyright © 2018 Thomas Bleeker (CBOR & ByteBuffer part)';
    }
    $item['externalRefs'] = [[
        'referenceCategory' => 'PACKAGE-MANAGER',
        'referenceType' => 'purl',
        'referenceLocator' => "pkg:composer/$name@" . ltrim($entry['version'], 'v'),
    ]];
    $packages[] = $item;
}

foreach ($notices as $path => $license) {
    if (!is_file($path) || ($approved[$path] ?? null) !== [$license, hash_file('sha256', $path)]) {
        throw new RuntimeException("Unreviewed license or changed notice: $path. Review before redistribution.");
    }
    $report[] = "$path ($license) — reviewed, retain this notice.";
}
$report[] = 'MIT components may be bundled with the GPL-2.0-only plugin with their notices intact.';
$report[] = 'The following runtime prerequisites are installed separately. No redistribution review is implied.';

$loader = $packageEntry('Composer', 'Composer loader', $argv[1] ?? 'NOASSERTION', 'MIT', 'https://getcomposer.org/');
$loader['comment'] = 'Only generated autoload support and its license are bundled.';
$loader['copyrightText'] = 'Copyright (c) Nils Adermann, Jordi Boggiano';
$packages[] = $loader;

$wikiRepo = 'https://github.com/dokuwiki/dokuwiki';
$twofactorRepo = 'https://github.com/cosmocode/dokuwiki-plugin-twofactor';
$attributeRepo = 'https://github.com/cosmocode/dokuwiki-plugin-attribute';
$phpRepo = 'https://github.com/php/php-src';
$phpSource = "$phpRepo/archive/refs/heads/PHP-8.4.tar.gz";
$external = [
    'DokuWiki' => [
        '2026-07-14d', "$wikiRepo/releases/download/release-2026-07-14d/dokuwiki-2026-07-14d.tgz", 'GPL-2.0-only',
        [
            'copyrightText' => 'Copyright 2004–2026 Andreas Gohr and the DokuWiki Community',
            'licenseComments' => "DokuWiki core license. See $wikiRepo/blob/release-2026-07-14d/COPYING",
        ],
    ],
    'twofactor' => [
        '2026-11-30', "$twofactorRepo/archive/refs/tags/2026-11-30.tar.gz", 'GPL-2.0-only',
        [
            'copyrightText' => 'Copyright 2012 Michael Kliewe (TOTP.php)',
            'licenseConcluded' => 'GPL-2.0-only AND BSD-2-Clause',
            'licenseComments' => "The README declares GPL-2.0-only. The TOTP.php notice links to BSD-2-Clause.\n"
                . "$twofactorRepo/blob/2026-11-30/README\n$twofactorRepo/blob/2026-11-30/TOTP.php\n"
                . 'https://github.com/PHPGangsta/GoogleAuthenticator/blob/master/LICENSE.md',
        ],
    ],
    'attribute' => [
        '2026-11-23', "$attributeRepo/archive/refs/tags/2026-11-23.tar.gz", 'GPL-2.0-only',
        [
            'licenseComments' => "The README declares GPL-2.0-only.\n"
                . "$attributeRepo/blob/2026-11-23/LICENSE\n$attributeRepo/blob/2026-11-23/README",
        ],
    ],
    'PHP' => [
        '8.4', $phpSource, 'PHP-3.01',
        [
            'copyrightText' => "Copyright (c) 1999 - 2024 The PHP Group\n"
                . 'Copyright (c) 1999-2006 Zend Technologies Ltd. (Zend Engine)',
            'licenseConcluded' => 'PHP-3.01 AND Zend-2.0',
            'licenseComments' => "PHP core uses PHP-3.01 and Zend Engine uses Zend-2.0.\n"
                . "$phpRepo/blob/PHP-8.4/LICENSE\n$phpRepo/blob/PHP-8.4/Zend/LICENSE",
        ],
    ],
    'ext-openssl' => [
        '8.4', $phpSource, 'PHP-3.01',
        [
            'copyrightText' => 'Copyright (c) The PHP Group',
            'licenseComments' => 'The PHP 8.4 extension uses PHP-3.01. '
                . 'OpenSSL 3.x uses Apache-2.0. Earlier releases use the OpenSSL and SSLeay licenses.'
                . "\n$phpRepo/blob/PHP-8.4/ext/openssl/openssl.c\nhttps://www.openssl-library.org/source/license/",
        ],
    ],
];
foreach ($external as $name => [$release, $url, $license, $licenseDetails]) {
    $item = array_replace($packageEntry($name, $name, $release, $license, $url), $licenseDetails);
    $item['comment'] = 'External prerequisite. Version denotes the compatibility target.';
    $packages[] = $item;
    $report[] = "$name $release ({$item['licenseConcluded']}) — {$item['licenseComments']}";
}

foreach (array_slice($packages, 1) as $item) {
    $edges[] = [
        'spdxElementId' => $plugin['SPDXID'],
        'relationshipType' => 'DEPENDS_ON',
        'relatedSpdxElement' => $item['SPDXID'],
    ];
}
$document = [
    'spdxVersion' => 'SPDX-2.3',
    'dataLicense' => 'CC0-1.0',
    'SPDXID' => 'SPDXRef-DOCUMENT',
    'name' => "twofactorpasskey-$version",
    'documentNamespace' => 'https://www.dokuwiki.org/plugin/twofactorpasskey/spdx/' . bin2hex(random_bytes(16)),
    'creationInfo' => [
        'created' => gmdate('Y-m-d\TH:i:s\Z'),
        'creators' => ['Tool: twofactorpasskey-sbom-1.0'],
    ],
    'packages' => $packages,
    'relationships' => $edges,
];
if (!is_dir('dist') && !mkdir('dist')) {
    throw new RuntimeException('Cannot create dist directory');
}
$files = [
    'sbom.spdx.json' => json_encode($document, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
    'license-review.txt' => implode("\n", $report),
];
foreach ($files as $name => $contents) {
    if (file_put_contents("dist/$name", $contents . "\n") !== strlen($contents) + 1) {
        throw new RuntimeException("Cannot write $name");
    }
}
