# Changelog

This file follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
The plugin uses [Semantic Versioning](https://semver.org/) for GitHub release
tags. DokuWiki Extension Manager uses the release date to detect updates.

## [0.2.1] - 2026-12-21

### Changed

- Change the plugin license from EUPL-1.2 to GNU GPL version 2 only
  (GPL-2.0-only) to align with DokuWiki's licensing requirements.
- Update Composer metadata, documentation and the release SBOM
  and license review accordingly.

Version 0.2.0 remains available under its original EUPL-1.2 license.
This release contains no functional changes and requires no migration.

## [0.2.0] - 2026-12-15

First public release, covering development through the internal 0.1.4
milestone and the pre-release security hardening.

### Added

- WebAuthn ES256 passkeys and security keys as a second factor for DokuWiki
  login and password-reset confirmation.
- Multiple named passkeys per account, with password-confirmed enrollment
  and removal. Expand a registered key in Two-Factor Settings to remove it.
- Czech, English, French, German and Spanish translations.
- DokuWiki PHPUnit tests and a Chromium browser test. Document Twofactor
  Google Authenticator as a test prerequisite and optional backup provider.
- A curated release archive with bundled runtime dependencies, a SHA-256
  checksum, an SPDX 2.3 JSON SBOM and a license review. The SBOM lists
  separately installed prerequisites and links to the versioned download.

### Changed

- Separate registered keys from the enrollment form. Enter the password and
  passkey name together, then verify the password before opening the browser
  prompt. Distinguish password, challenge, verification and storage failures.
- Serialize WebAuthn responses directly from their binary fields.
- Document support for DokuWiki Mort or later and the ES256 requirement.
  Maintain the DokuWiki listing source and screenshot in the repository.
- Check that release metadata dates agree before packaging. Verify archive
  contents and checksum after packaging or on demand with Python 3.11 or
  later via `uv run --no-project`.
- Pin test dependencies to Attribute 2026-11-23 and Twofactor 2026-11-30.
- Document staged-file review, publication, Extension Manager installation
  and updates, and successful password-reset checks. Consolidate development
  and CI tasks in `PLANS.md`.

### Fixed

- Preserve existing two-factor verification when adding a passkey. Removing
  a key still invalidates remembered passkey logins.

### Security

- Complete the pre-release source, dependency, storage and packaging audit.
  The audit found no critical or high-severity authentication bypass.
- Reject malformed or unsupported WebAuthn Token Binding data before
  verification.
- Declare PHP 8.4 through 8.x compatibility in the plugin metadata.
- Document Attribute data storage, permissions, backups and optional
  relocation, plus Apache, nginx, Caddy and IIS access protections.
- Normalize archive ownership to numeric 0:0, with 0644 files and 0755
  directories. Reject unsafe ownership or modes during verification.

[0.2.1]: https://github.com/brozkeff/dokuwiki-plugin-twofactorpasskey/releases/tag/v0.2.1
[0.2.0]: https://github.com/brozkeff/dokuwiki-plugin-twofactorpasskey/releases/tag/v0.2.0
