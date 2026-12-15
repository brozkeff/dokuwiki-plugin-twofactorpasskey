#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
php tools/check-release-dates.php
composer install --no-dev --no-plugins --no-scripts --no-interaction --prefer-dist
version=$(composer --version --no-ansi 2>/dev/null | awk '/^Composer (version )?[0-9]/{print ($2=="version" ? $3 : $2)}')
php tools/sbom.php "${version:-NOASSERTION}" "${1:-}"
archive=dist/twofactorpasskey.tar.gz
tar -czf "$archive" \
    --sort=name \
    --owner=0 --group=0 --numeric-owner \
    --mode='u=rwX,go=rX' \
    --transform='s,^dist/,,;s,^,twofactorpasskey/,' \
    -T tools/release-files.txt
(cd dist && sha256sum twofactorpasskey.tar.gz > twofactorpasskey.tar.gz.sha256)

uv run --no-project tools/check-release.py
