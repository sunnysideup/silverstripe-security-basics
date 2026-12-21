<?php

declare(strict_types=1);

use SilverStripe\Control\Director;
use SilverStripe\Core\Environment;
use SilverStripe\HybridSessions\HybridSession;
use Sunnysideup\SecurityBasics\Api\DevSiteGate;

if (Director::isDev()) {
    // Maintenance gate for non-live sites: fails closed. The command line is not reachable from the web.
    // SS_ALLOW_AS_DEV_SITE=true (or 1) is for local development: no gate at all (see docs/en/INDEX.md).
    // Any other value is a comma separated list of allowed IP addresses (or CIDR ranges), e.g. to look at a remote site.
    // Behind a proxy, set SS_TRUSTED_PROXY_IPS (as core does), otherwise requests with proxy headers are refused.
    if (
        PHP_SAPI !== 'cli'
        && ! DevSiteGate::isAllowed(
            $_SERVER,
            (string) Environment::getEnv('SS_ALLOW_AS_DEV_SITE'),
            (string) Environment::getEnv('SS_TRUSTED_PROXY_IPS')
        )
    ) {
        http_response_code(503);
        die('Site under urgent maintenance. Please come back soon.');
    }
} else {
    // Live and test: check the environment is complete, but only where a developer is looking:
    // the command line (dev/build, tasks) and /dev/ pages. Visitors never trigger these notices.
    $isCli = Environment::isCli();
    $isDevUrl = ! $isCli
        && isset($_SERVER['REQUEST_URI'])
        && str_starts_with((string) $_SERVER['REQUEST_URI'], '/dev/');

    if ($isCli || $isDevUrl) {
        if (! Environment::getEnv('SS_MFA_SECRET_KEY')) {
            user_error('Make sure to complete MFA Settings - add a SS_MFA_SECRET_KEY to your .env file');
        }
    }

    // Hybrid sessions are only started on the command line, as before. Starting them for /dev/ pages only
    // would give those pages a different session store than the rest of the site.
    if ($isCli && class_exists(HybridSession::class)) {
        if (! Environment::getEnv('SS_SESSION_KEY')) {
            user_error(
                'Make sure to complete HybridSession: add SS_SESSION_KEY to your .env file.'
                . ' See https://github.com/silverstripe/silverstripe-hybridsessions'
            );
        } else {
            HybridSession::init(Environment::getEnv('SS_SESSION_KEY'));
        }
    }

    unset($isCli, $isDevUrl);
}
