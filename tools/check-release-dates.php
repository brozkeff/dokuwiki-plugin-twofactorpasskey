<?php

declare(strict_types=1);

/** Return an explanation if the local release dates are missing or inconsistent. */
function checkReleaseDates(string $root): ?string
{
    $sources = [
        'plugin.info.txt' => '/^date\s+(\S+)\s*$/m',
        'docs/plugin-twofactorpasskey.txt' => '/^lastupdate\s*:\s*(\S+)\s*$/m',
    ];
    $dates = [];
    foreach ($sources as $file => $pattern) {
        $contents = @file_get_contents($root . '/' . $file);
        if ($contents === false || preg_match_all($pattern, $contents, $matches) !== 1) {
            return "Expected exactly one date in $file";
        }
        $date = $matches[1][0];
        $parsed = DateTimeImmutable::createFromFormat('!Y-m-d', $date);
        if ($parsed === false || $parsed->format('Y-m-d') !== $date) {
            return "Invalid date in $file: $date";
        }
        $dates[$file] = $date;
    }
    if (count(array_unique($dates)) !== 1) {
        return 'Release dates differ: ' . implode(', ', array_map(
            static fn ($file, $date) => "$file=$date",
            array_keys($dates),
            $dates
        ));
    }
    return null;
}

if (isset($_SERVER['SCRIPT_FILENAME']) && realpath($_SERVER['SCRIPT_FILENAME']) === __FILE__) {
    $error = checkReleaseDates(dirname(__DIR__));
    if ($error !== null) {
        fwrite(STDERR, $error . PHP_EOL);
        exit(1);
    }
    echo "Release dates match.\n";
}
