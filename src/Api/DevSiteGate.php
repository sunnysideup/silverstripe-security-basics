<?php

declare(strict_types=1);

namespace Sunnysideup\SecurityBasics\Api;

use Symfony\Component\HttpFoundation\IpUtils;

/**
 * Decides who may see a site on a "dev" environment (used by _config.php). Fails closed.
 *
 * The visitor address is REMOTE_ADDR, the address of whoever connected to PHP. That can not be faked.
 * Headers such as X-Forwarded-For can be set by any visitor, so they are only used when REMOTE_ADDR is a
 * proxy that you list in SS_TRUSTED_PROXY_IPS (the same setting core uses). Then the address is the first one,
 * counting from the end of the list, that is not a trusted proxy.
 *
 * A request with proxy headers from a sender that is not a trusted proxy is a proxy you did not tell us about
 * (for example a reverse proxy on the same server, which makes every visitor look like 127.0.0.1).
 * Those requests are refused, rather than treated as local.
 *
 * Not covered: files the web server sends without starting PHP (e.g. images in assets/) and a proxy that
 * adds no header at all. For real protection, also restrict the site in the web server or use HTTP basic auth.
 */
final class DevSiteGate
{
    /**
     * $_SERVER keys that only a proxy (or a visitor pretending to be one) sets.
     */
    private const PROXY_HEADER_KEYS = [
        'HTTP_X_FORWARDED_FOR',
        'HTTP_FORWARDED',
        'HTTP_X_REAL_IP',
        'HTTP_CLIENT_IP',
        'HTTP_CF_CONNECTING_IP',
        'HTTP_TRUE_CLIENT_IP',
    ];

    private const LOOPBACK = ['127.0.0.0/8', '::1'];

    /**
     * @param array<string, mixed> $server         usually $_SERVER
     * @param string               $setting        SS_ALLOW_AS_DEV_SITE: "true"/"1" for no gate, or a list of IP addresses / CIDR ranges
     * @param string               $trustedProxies SS_TRUSTED_PROXY_IPS: list of IP addresses / CIDR ranges
     */
    public static function isAllowed(array $server, string $setting, string $trustedProxies = ''): bool
    {
        $setting = trim($setting);
        if (in_array(strtolower($setting), ['true', '1', 'yes', 'on'], true)) {
            return true;
        }

        $remote = trim((string) ($server['REMOTE_ADDR'] ?? ''));
        if (false === filter_var($remote, FILTER_VALIDATE_IP)) {
            return false;
        }

        $proxies = self::toList($trustedProxies);
        $client = $remote;
        if ([] !== $proxies && IpUtils::checkIp($remote, $proxies)) {
            $client = self::clientBehindProxies($server, $remote, $proxies);
            if ('' === $client) {
                return false;
            }
        } elseif (self::hasProxyHeaders($server)) {
            // someone we do not trust says they are a proxy: we can not know who the visitor is.
            return false;
        }

        $allowed = array_merge(self::LOOPBACK, self::toList($setting));

        return IpUtils::checkIp($client, $allowed);
    }

    /**
     * @param array<string, mixed> $server
     * @param string[]             $proxies
     */
    private static function clientBehindProxies(array $server, string $remote, array $proxies): string
    {
        $header = trim((string) ($server['HTTP_X_FORWARDED_FOR'] ?? ''));
        if ('' === $header) {
            return $remote;
        }

        // walk from the end: the last entries were added by our own proxies, earlier ones by the visitor
        foreach (array_reverse(self::toList($header)) as $ip) {
            if (false === filter_var($ip, FILTER_VALIDATE_IP)) {
                return '';
            }
            if (! IpUtils::checkIp($ip, $proxies)) {
                return $ip;
            }
        }

        // every entry is one of our proxies
        return $remote;
    }

    /**
     * @param array<string, mixed> $server
     */
    private static function hasProxyHeaders(array $server): bool
    {
        foreach (self::PROXY_HEADER_KEYS as $key) {
            if ('' !== trim((string) ($server[$key] ?? ''))) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return string[]
     */
    private static function toList(string $value): array
    {
        return array_values(array_filter(array_map('trim', explode(',', $value)), static fn (string $item): bool => '' !== $item && '*' !== $item));
    }
}
