# Development and releases

## AI Policy

General DokuWiki AI policy applies here too:

"AI assisted coding is okay if you understand the code you are contributing
and can explain it in your own words. You should be able to answer questions
about the code you contribute without copying responses from AI."

Development uses Codex GPT 6.3 Astra and 6.2 Sol.

## Authentication

Twofactor selects the default provider and handles login cookies and attempt
limits. The passkey provider checks the wiki password before enrollment.
Adding a key preserves the verified session. Removing a key rotates the
provider secret and invalidates remembered passkey logins on all devices.

The verifier checks the account, origin and relying party ID. Challenges
expire after five minutes, work once and are replaced when the same
operation starts again. Local tests can use `http://localhost`.

The plugin supports ES256 (COSE -7), requires user presence, requests user
verification when available and accepts touch-only U2F keys. It does not
request attestation. Validate keys and signatures before adding an algorithm.

Attribute stores credential records and the cookie secret. See the
[storage guidance](README.md) for permissions, backups and optional
relocation. Keep storage migration separate from installation and updates.
Nonzero device-bound counters must advance. Synced copies can have
independent counters, and the plugin retains the highest value it has seen.

## Tests

Use a disposable DokuWiki checkout with its test dependencies installed.
Install this plugin and its Composer dependencies, plus Attribute, Twofactor
and Twofactor Google Authenticator. The tested versions were Mort
`2026-07-14d`, Attribute `2026-11-23`, Twofactor `2026-11-30` and Twofactor
Google Authenticator `2022-04-07`. Run from DokuWiki's `_test` directory:

```sh
vendor/bin/phpunit --stderr --group plugin_twofactorpasskey,plugin_twofactor
```

Set up the [browser test fixture](tools/browser-test.mjs) with a disposable
account. A failed test can leave a virtual key registered. Run from the
plugin directory:

```sh
node tools/browser-test.mjs
DOKUWIKI_TEST_PROTOCOL=u2f node tools/browser-test.mjs
```

Before a release, also complete a password reset for a disposable account
with a passkey and accessible mailbox. Follow the reset email and confirm
that sign-in works with the new password and the registered passkey.

## Release runbook

Use the repository root, an authenticated `gh` CLI and push access to
`origin`. Set `tag` to the intended SemVer tag, including the leading `v`.
Build tools are PHP 8.4–8.x with OpenSSL, Composer, GNU tar, `awk`,
`sha256sum` and `uv`.

1. Finalize the [changelog](CHANGELOG.md) and use the same `YYYY-MM-DD`
   release date there, in `plugin.info.txt` and in
   [the DokuWiki page source](docs/plugin-twofactorpasskey.txt).
   Extension Manager offers upgrades when the listing date is newer than
   the installed plugin date.
2. Run the tests and manual reset check above. Review the staged diff with
   `git diff --cached --check`, commit and build from a clean working tree.

   ```sh
   sh tools/release.sh "$tag"
   uv run --no-project --with spdx-tools pyspdxtools -i dist/sbom.spdx.json
   ```

   The build checks metadata dates, installs locked production dependencies
   and verifies the archive contents, ownership, permissions and checksum.
   The archive includes the SPDX SBOM and license review. Review source
   and redistribution terms before approving a changed license notice or
   changing the release file list.
3. Tag the built commit with an annotated tag and push the release branch
   and tag to `origin`. Create a GitHub draft release from that tag.

   ```sh
   git tag -a "$tag" -m "Release $tag"
   git push origin HEAD "$tag"
   gh release create "$tag" --verify-tag --draft --title "$tag" \
       --notes-from-tag dist/twofactorpasskey.tar.gz \
       dist/twofactorpasskey.tar.gz.sha256
   ```

4. Review the draft notes and assets, then publish the stable release with
   `gh release edit "$tag" --draft=false --latest`. Download the archive
   from the listing's `downloadurl` and verify it against the release checksum.
   Keep the archive filename stable for the `releases/latest/download/` URL.
5. On a disposable supported wiki with Attribute and Twofactor, use
   Extension Manager's **Install from URL** and test enrollment and login.
   Update the [DokuWiki listing](https://www.dokuwiki.org/plugin:twofactorpasskey)
   from the page source and verify the advertised compatibility and date.
   Confirm Extension Manager offers and installs the update from an older
   plugin date.

To recheck a local archive, retain the installed dependencies and generated
reports and run `uv run --no-project tools/check-release.py`.

See [PLANS.md](PLANS.md#github-actions) for CI work.
