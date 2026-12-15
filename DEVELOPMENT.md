# Development and releases

## AI Policy

General DokuWiki AI policy applies here too:

"AI assisted coding is okay if you understand the code you are contributing
and can explain it in your own words. You should be able to answer questions
about the code you contribute without copying responses from AI."

Development uses Codex GPT 6.3 Astra and 6.2 Sol.

## Authentication

Twofactor selects the default provider and handles login cookies and attempt
limits. The passkey provider checks the wiki password before issuing a
registration challenge. Adding a key preserves an existing verified session.
Removing a key rotates the provider secret and invalidates remembered
passkey logins on all devices.

The verifier checks the account, origin and relying party ID. Each challenge
expires after five minutes and works once. Starting the same operation in a
second tab replaces the first challenge. For local tests, the plugin also
accepts `http://localhost`.

The plugin requires user presence. It requests user verification when
available and accepts touch-only U2F keys. It does not request device attestation.
Only ES256 (COSE -7) appears in `WebAuthn::ALGORITHMS` initially.
Add an algorithm only after the verifier can validate its keys and signatures.

Attribute stores credential IDs and public keys with their labels, user
handles, counters and flags. It also stores the cookie secret. Protect this
storage and its backups. The public documentation describes moving Attribute
storage outside the web root; never migrate a live store as part of plugin
installation or update. Device-bound counters must advance when nonzero.
Synced copies can have independent counters. The plugin keeps the highest
value it has seen.

## Tests

Use a disposable DokuWiki checkout with its test dependencies installed.
Install this plugin and its Composer dependencies, plus Attribute, Twofactor,
and Twofactor Google Authenticator. The PHPUnit fixture used Mort
`2026-07-14d`, Attribute `2026-11-23`, Twofactor `2026-11-30`, and Twofactor
Google Authenticator `2022-04-07`. Run PHPUnit from DokuWiki’s `_test` directory.
`plugin.info.txt` carries both `phpmin`/`phpmax` for Extension Manager and
`minphp`/`maxphp` for the standard DokuWiki test matrix.

```sh
vendor/bin/phpunit --stderr --group plugin_twofactorpasskey,plugin_twofactor
```

Follow the fixture instructions in [the browser test](tools/browser-test.mjs).
Use a disposable account because a failed run can leave a virtual key
registered. Run both commands from the plugin directory.

```sh
node tools/browser-test.mjs
DOKUWIKI_TEST_PROTOCOL=u2f node tools/browser-test.mjs
```

The browser test checks that password reset prompts for a passkey and that
cancelling leaves the reset unsubmitted. For a release, also test a successful
reset with a disposable account that has a passkey and a mailbox you can read.
Complete the passkey prompt, follow the reset email, and confirm you can sign
in with the new password and the registered passkey.

The test suite checks that the dates in `plugin.info.txt` and the local
DokuWiki page source match. Run `php tools/check-release-dates.php` to check
them independently. The release script also runs this check. The published
DokuWiki page needs a separate check.

## Release

Run `sh tools/release.sh v0.2.0` with PHP 8.4 or later in the PHP 8 series, OpenSSL,
Composer, GNU tar, `awk`, `sha256sum`, and `uv`. The script installs the
production dependencies from `composer.lock` and writes the plugin archive
and its SHA-256 checksum to `dist/`. The directory and the archive both
contain an SPDX 2.3 JSON SBOM and a license review. The script checks the
dates before building and verifies the archive contents and checksum after
building. Archive entries use numeric owner and group `0:0`, mode `0644` for
files and `0755` for directories; the verifier rejects other metadata. The
verifier declares Python 3.11 or later in its inline metadata.
Pass the intended GitHub release tag so the SBOM can link to that tag's
download asset. Omit the tag when building a local archive with no planned
GitHub release.

To check an existing build, run `uv run --no-project tools/check-release.py`
from the plugin directory. It compares the files listed in
`tools/release-files.txt` against the archive, including the locally installed
production dependencies and generated reports. Install the dependencies and
retain the generated reports to verify an existing archive. This checks local
build inputs. Verify the published release and page separately.

### Release runbook

The commands use `v0.2.0`, the first public release, and require a configured
`origin`, an authenticated `gh` CLI, and the build tools listed above. GitHub
uses the SemVer tag. DokuWiki Extension Manager and the SBOM identify the
plugin by its `YYYY-MM-DD` release date. Extension Manager offers an update
when the page lists a date later than the installed plugin's date.

1. Complete the planned security audit before releasing `v0.2.0` and record
   its outcome in `CHANGELOG.md`. When the release is ready, date the changelog
   entry and set `date` in `plugin.info.txt` and `lastupdate` in
   [`docs/plugin-twofactorpasskey.txt`](docs/plugin-twofactorpasskey.txt) to the
   same date. Revise the page if behavior or requirements changed.
2. Run the PHPUnit and browser tests and the manual password-reset check
   described above. Review the changes and run the local date check.

   ```sh
   php tools/check-release-dates.php
   git diff --check
   git status --short
   ```

3. Stage the reviewed files and check the staged diff for whitespace errors.
   Commit the changes and confirm the working tree is clean before building.
   If any tracked files change afterwards, commit and rebuild before tagging.

   ```sh
   git add <reviewed-files>
   git diff --cached --check
   git commit -m "Release 0.2.0"
   git status --short
   sh tools/release.sh v0.2.0
   uv run --no-project tools/check-release.py
   ```

   Verify the SBOM as described below. The build compares archive contents to
   local inputs. The SBOM's creation timestamp and random document namespace
   prevent byte-for-byte reproduction. Keep the generated reports and
   installed dependencies when rechecking this build.
4. Confirm the working tree is still clean and the commit is the one to release.
   Create an annotated tag and push the branch and that specific tag:

   ```sh
   git status --short
   git tag -a v0.2.0 -m "Release v0.2.0"
   git push origin master
   git push origin v0.2.0
   ```

5. Create a draft release using the existing remote tag. Attach the archive and
   checksum together, review the notes and assets, then publish it as latest:

   ```sh
   gh release create v0.2.0 --verify-tag --draft --title "v0.2.0" \
       --notes-from-tag dist/twofactorpasskey.tar.gz \
       dist/twofactorpasskey.tar.gz.sha256
   gh release view v0.2.0
   gh release edit v0.2.0 --draft=false --latest
   ```

   Edit the release notes before publication if the tag message is insufficient.
   Keep the asset filename unchanged so the `releases/latest/download/` URL in
   the page remains stable. Confirm the latest URL downloads the new asset.
6. On a disposable Mort wiki with Attribute and Twofactor installed, use
   **Install from URL** in Extension Manager with the published GitHub
   archive URL. Test passkey enrollment and login on the clean install.
7. After the first GitHub release and these checks succeed, create the
   [DokuWiki plugin page](https://www.dokuwiki.org/plugin:twofactorpasskey)
   from the local page source. Upload
   [`docs/twofactorpasskey_plugin_example1.png`](docs/twofactorpasskey_plugin_example1.png)
   to DokuWiki and use its public image URL in `screenshot_img`. Confirm that
   the screenshot renders and that Extension Manager finds the listing with
   the advertised compatibility and update date. To check the update path,
   start with a disposable installation whose plugin date is older than
   `lastupdate` and confirm Extension Manager installs the new package.

### GitHub Actions

See [PLANS.md](PLANS.md#github-actions) for planned workflows. Physical
authenticator and password-manager checks remain manual.

### Release reports

GitHub source archives such as `zipball/master` omit the ignored `vendor/`
directory and cannot provide the bundled dependencies. The release asset
contains them.

To regenerate just the reports after installing production dependencies,
run `php tools/sbom.php`. For release reports, pass the Composer version and
the GitHub release tag, in that order. Validate the SBOM with the SPDX tools.

```sh
uv run --no-project --with spdx-tools pyspdxtools -i dist/sbom.spdx.json
```

The generator compares installed packages with the lock file and checks
license identifiers and notice hashes. It stops if a notice changes or
lacks approval. Review source and redistribution terms before changing
approvals or the release file list. The SBOM lists external prerequisites
separately from bundled packages.

The SBOM documents components for Annex I, Part II of the Cyber Resilience Act.
Maintainers still need to monitor and report vulnerabilities and provide updates.
