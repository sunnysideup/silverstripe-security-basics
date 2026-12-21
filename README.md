# Security Basics

Sensible security defaults for Silverstripe sites. Install it and most of it works without any config.

| What | Where |
|---|---|
| Password strength check (entropy, no reuse of the last 6), forced SSL on live and test, secure session cookie | `_config/security.yml` |
| Bcrypt cost 12 for new hashes, old hashes upgraded when someone logs in | `BlowfishRehashEncryptor`, `_config/stale-passwords.yml` |
| Removes weak and stale password hashes (so a stolen database is less useful) | `StalePasswordCleaner`, `StalePasswordsMemberExtension` |
| Every login attempt recorded | `_config/login-recording.yml` |
| Removes leftover "Default Admin" members on dev/build | `DefaultAdminCleaner`, `CleanDefaultAdminMemberExtension` |
| Gate for non-live sites (`SS_ALLOW_AS_DEV_SITE`, `SS_TRUSTED_PROXY_IPS`) and environment checks for MFA / hybrid sessions | `_config.php`, `DevSiteGate` |
| Security headers and CSP defaults (needs `firesphere/cspheaders`) | `_config/csp.yml` |

## Documentation

-   [Developer Docs](docs/en/INDEX.md)

## Installation

```shell
composer require sunnysideup/security-basics
```

Every default is a normal Silverstripe config setting. Override it in `app/_config`.
To see what can be configured, search the module for `private static`.

## Contributing

We welcome any contributions.
See [CONTRIBUTING.md](CONTRIBUTING.md) for more details.

## Paid assistance

You can pay us to create an improved / adapted version of this module for your own projects.
Please contact us if you like to find out more: [www.sunnysideup.co.nz](https://www.sunnysideup.co.nz).

## Author

Sunny Side Up Ltd.
