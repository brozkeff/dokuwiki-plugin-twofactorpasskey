# Twofactor Passkey for DokuWiki

Use a passkey or FIDO security key after entering your wiki password.
You can register several keys and keep TOTP as a backup with the optional
[Twofactor Google Authenticator](https://www.dokuwiki.org/plugin:twofactorgoogleauth)
provider.

As of December 2026, the plugin is still in early development.
Evaluate it carefully before using it in production.

## Requirements

- DokuWiki Mort or later on HTTPS. Older releases are untested and unsupported.
- PHP 8.4+ (8.x) with OpenSSL
- plugins [Attribute](https://www.dokuwiki.org/plugin:attribute) and
  [Twofactor](https://www.dokuwiki.org/plugin:twofactor)
- An authentication backend that can verify the current wiki password
- A browser with JavaScript and WebAuthn, and a key that supports ES256 (P-256)

Chromium tests used virtual CTAP2 and USB U2F authenticators.
Firefox tests used the Proton Pass and KeePassXC-Browser extensions and a
physical GoTrust Idem Key (USB-A) with a PIN set.

## Installation

1. Enable Attribute and Twofactor.
2. Set DokuWiki’s `baseurl` to the full HTTPS URL of your wiki. Changing
   the hostname later may require users to register their keys again.
3. Unpack [the release](https://github.com/brozkeff/dokuwiki-plugin-twofactorpasskey/releases)
   into `lib/plugins/` and enable `twofactorpasskey`.

Use the curated release archive for production. It contains only the runtime
files and reviewed dependency files. A source checkout is intended for
development; after cloning it, run
`composer install --no-dev --no-plugins --no-scripts` in
`lib/plugins/twofactorpasskey/`.

## Setup and recovery

Open **Two-Factor Settings**, choose **Passkeys** and click **Setup**.
Enter your wiki password and a name for the key. Click **Add a passkey**
and follow the browser prompt.

Keep a spare key or another login method. If you have a second factor set up,
the wiki asks for it when you reset your password. If you lose access to every
method, ask a wiki administrator to reset your two-factor settings.

## Security and storage

The private passkey remains in the authenticator. The Attribute plugin stores
credential IDs, public keys, counters, labels, user handles and authentication
cookie secrets. Its files are serialized and usually compressed, not encrypted.
Protect the Attribute store and its backups like other authentication data.

By default Attribute uses `data/attribute` under DokuWiki's `savedir`. Prefer a
`savedir` outside the web root. Alternatively, set Attribute's `store` option to
an absolute directory outside the web root. Attribute does not migrate existing
files when this option changes: during maintenance, back up and copy the complete
directory, preserve its filenames and contents, change the option, and verify
TOTP and passkey login before retiring the protected rollback copy.

Allow access only to the PHP service account. Typical modes are `0700` for the
directory and `0600` for files. If a separate maintenance account needs access,
use a dedicated group with `0750` directories and `0640` files. Apply equivalent
SELinux or AppArmor policy and protect backups the same way.

The included `.htaccess` denies internal plugin paths on Apache when overrides
and the required modules are enabled. nginx, Caddy and IIS ignore `.htaccess`.
Their configuration must deny dotfiles, Composer manifests, `dist/`, `vendor/`,
`_test/` and `tools/` below the plugin directory. For nginx, place an equivalent
rule before the general PHP handler, adjusting the URL prefix if necessary:

<!-- markdownlint-disable MD013 -->

```nginx
location ~ /lib/plugins/twofactorpasskey/(?:\.|composer\.(?:json|lock)$|dist/|vendor/|_test/|tools/) {
    return 404;
}
```

<!-- markdownlint-enable MD013 -->

This is especially important for development checkouts: Composer dependencies
can contain their own executable examples and tests. The curated release archive
excludes them.

## License

Copyright 2026 Martin "brozkeff" Malec. [GNU General Public License version 2 only (GPL-2.0-only)](LICENSE).
The release includes MIT notices for lbuchs/WebAuthn and the Composer loader.

[Development and release guide](https://github.com/brozkeff/dokuwiki-plugin-twofactorpasskey/blob/master/DEVELOPMENT.md)
