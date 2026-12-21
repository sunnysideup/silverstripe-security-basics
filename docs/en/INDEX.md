# Security Basics

# Login recording

`Security.login_recording` is `true` (`_config/login-recording.yml`): every login attempt, password or one-time-code,
is stored in `LoginAttempt`. Those rows hold IP addresses, so delete old ones with your own retention rule.
The lock-out is left at the core defaults (10 failed attempts, then 15 minutes). Do not set it weaker in your project.

# Password hashes (`_config/stale-passwords.yml`)

- **Cost.** `BlowfishRehashEncryptor` replaces core's `blowfish` encryptor under the same name (so stored hashes
  keep working). Cost is `blowfish_cost` (default 12; core is 10). When someone logs in and their hash has a lower cost,
  it is rewritten at the new cost (`rehash_on_login`, default true). Written with SQL, so no password rules,
  "password changed" email or history entry. The config block has `Before: '#coreencryptors'` on purpose:
  config arrays merge and `PasswordEncryptor` uses the first class listed.
- **`StalePasswordCleaner`** removes password hashes you do not want in a stolen database:
  1. weak hashes: any `PasswordEncryption` not in `allowed_algorithms` (default `blowfish`), and weak rows in `MemberPassword`;
  2. stale hashes: no successful login for `inactive_after` (default `-24 months`), CMS users `inactive_after_cms`
     (default `-6 months`). Set either to an empty string to switch that group off (e.g. only clear CMS users). CMS = groups (and child groups) with `CMS_ACCESS*` or one of `cms_permission_codes`
     (default `ADMIN`; add your own, e.g. a shop admin code).
  Last activity = latest of: newest successful `LoginAttempt`, `Member.Created`, newest `MemberPassword`.
  The password, salt and (for stale members) password history are cleared; nothing else. The member logs in with a
  one-time code or "lost password". `lang/en.yml` makes core's "no password" login message say so.
- **It needs a login record.** `LoginAttempt` (`Security.login_recording` is switched on in `_config/login-recording.yml`)
  must keep successful rows longer than `inactive_after`. A period is skipped until the oldest `LoginAttempt` row is
  older than that period, so switching this on never clears everyone at once. `dry_run: true` only reports numbers.
- **Run it** from a daily task: `Sunnysideup\SecurityBasics\Security\StalePasswordCleaner::create()->run()` returns
  `['messages' => [...], 'counts' => [...]]`. Sites without a cron job do nothing: it runs on `dev/build` (not on dev
  environments, `run_on_dev_build`, default true). Sites with a daily task set `run_on_dev_build: false`.
- Silverstripe 6: uses only SQL plus `Permission`, `PermissionRoleCode` and `Group`; the encryptor extends
  `PasswordEncryptor_Blowfish`. Both extensions use the `onRequireDefaultRecords` hook (called `requireDefaultRecords` in
  Silverstripe 5) and extend `SilverStripe\Core\Extension` (`DataExtension` is gone in 6).

# Default admin clean-up

`DefaultAdminCleaner` deletes "Default Admin" members other than the current one on dev/build
(`CleanDefaultAdminMemberExtension`) and on every flush from the command line, so it also works after a database is copied
from another environment. It runs once per process and reports how many it removed. The current default admin
(`SS_DEFAULT_ADMIN_*`) is kept.

A member is only removed if it has all three of: the first name "Default Admin", membership of the administrators group and
no stored password (a default admin logs in with the `.env` credentials). So a visitor who edits their own first name can not
get an account removed this way. Note that the first name is translated by core: the cleaner looks for the English one.

# Security defaults (`_config/security.yml`)

- Passwords: the Silverstripe 6 entropy check (`EntropyPasswordValidator`), pinned at strength 2 ("medium"), and no reuse of
  the last 6 passwords. It is stronger than character rules: "Password1!" has all four character types but is rejected,
  and a random password needs about 14 characters. For a stricter check, set `password_strength: 3` (strong) in your project:

  ```yaml
  SilverStripe\Security\Validation\EntropyPasswordValidator:
    password_strength: 3
  ```

- Forced SSL redirect on `live` and `test` (not on `dev`).
- Session cookie is secure-only.
- The login form gives the same message for a wrong password and for an account without a password (`lang/en.yml`),
  so it does not show which email addresses have an account.

# Security headers (`_config/csp.yml`)

Only applies when `firesphere/cspheaders` is installed. Sets SRI, nonces, HSTS and the usual headers
(`x-xss-protection` is `0`: the old browser filter is deprecated and can be abused). HSTS does not include subdomains by
default: switch `include_subdomains` on only when every subdomain is served over https. The Content-Security-Policy
itself is off: every site needs its own list of allowed hosts, set `csp_config.enabled` and the `*-src` lists in the project.

# Non-live sites (`_config.php`, `DevSiteGate`)

On a dev environment, only visitors on 127.0.0.1 and ::1 can see the site; everyone else gets a 503 "under maintenance" page.
The gate fails closed. The visitor is the address that connected to PHP (`REMOTE_ADDR`), which can not be faked.
Headers like `X-Forwarded-For` can be set by any visitor, so they are only believed when the sender is a proxy you list
in `SS_TRUSTED_PROXY_IPS` (the setting core uses for the same thing).

Set in .env for local dev (no gate at all):

```.env
SS_ALLOW_AS_DEV_SITE=true
```

Or, to let specific visitors see a non-live site (comma separated IP addresses or CIDR ranges; only a dev environment is gated):

```.env
SS_ALLOW_AS_DEV_SITE="123.123.123.123,198.51.100.0/24"
```

Behind a reverse proxy or CloudFlare, say which proxies you trust:

```.env
SS_TRUSTED_PROXY_IPS="127.0.0.1" # your proxy, comma separated, CIDR ranges are fine. "*" is ignored by the gate.
```

- A request that has proxy headers (`X-Forwarded-For`, `X-Real-IP`, `CF-Connecting-IP`, ...) from a sender that is not a trusted
  proxy is refused. Without that, a proxy on the same server would make every visitor look like 127.0.0.1.
- From a trusted proxy, the visitor is the last `X-Forwarded-For` entry that is not a trusted proxy. Earlier entries are ignored,
  because the visitor can write those. Only `X-Forwarded-For` is read: configure your proxy to set it.
- Limits: files that the web server sends without starting PHP (e.g. images in `assets/`) are not covered, and neither is a proxy
  that adds no header at all (then every visitor looks like the proxy). For real protection of a non-live site also restrict it
  in the web server, or add core's basic auth for the whole site: `SS_USE_BASIC_AUTH=ADMIN` in .env (a permission code; use it over https only).

# Live environment checks (`_config.php`)

On live and test, on the command line and on `/dev/` pages, a notice is raised if `SS_MFA_SECRET_KEY` is missing.
On the command line, `SS_SESSION_KEY` is also required and hybrid sessions are started with it.

# Tests

`tests/php` (`StalePasswordCleanerTest`, `SecurityDefaultsTest` need a test database): `vendor/bin/phpunit vendor/sunnysideup/security-basics/tests/php`
