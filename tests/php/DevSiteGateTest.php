<?php

declare(strict_types=1);

namespace Sunnysideup\SecurityBasics\Tests;

use PHPUnit\Framework\TestCase;
use Sunnysideup\SecurityBasics\Api\DevSiteGate;

/**
 * Made-up documentation addresses only (RFC 5737 / RFC 3849).
 */
class DevSiteGateTest extends TestCase
{
    public function testLocalVisitorsAreAllowed(): void
    {
        $this->assertTrue(DevSiteGate::isAllowed(['REMOTE_ADDR' => '127.0.0.1'], ''));
        $this->assertTrue(DevSiteGate::isAllowed(['REMOTE_ADDR' => '::1'], ''));
    }

    public function testStrangersAreRefused(): void
    {
        $this->assertFalse(DevSiteGate::isAllowed(['REMOTE_ADDR' => '198.51.100.7'], ''));
        $this->assertFalse(DevSiteGate::isAllowed([], ''));
        $this->assertFalse(DevSiteGate::isAllowed(['REMOTE_ADDR' => 'not-an-ip'], 'true,not-an-ip'));
    }

    public function testListedAddressesAndRangesAreAllowed(): void
    {
        $setting = ' 203.0.113.5 , 198.51.100.0/24 ';
        $this->assertTrue(DevSiteGate::isAllowed(['REMOTE_ADDR' => '203.0.113.5'], $setting));
        $this->assertTrue(DevSiteGate::isAllowed(['REMOTE_ADDR' => '198.51.100.200'], $setting));
        $this->assertFalse(DevSiteGate::isAllowed(['REMOTE_ADDR' => '203.0.113.6'], $setting));
    }

    public function testTrueSwitchesTheGateOff(): void
    {
        foreach (['true', 'TRUE', '1', 'yes', 'on'] as $setting) {
            $this->assertTrue(DevSiteGate::isAllowed(['REMOTE_ADDR' => '198.51.100.7'], $setting));
        }
        // a wildcard is not "everyone"
        $this->assertFalse(DevSiteGate::isAllowed(['REMOTE_ADDR' => '198.51.100.7'], '*'));
    }

    public function testFakedHeadersFromAStrangerDoNotHelp(): void
    {
        $server = ['REMOTE_ADDR' => '198.51.100.7', 'HTTP_X_FORWARDED_FOR' => '127.0.0.1'];
        $this->assertFalse(DevSiteGate::isAllowed($server, '', ''));
        $this->assertFalse(DevSiteGate::isAllowed($server, '', '203.0.113.1'));
    }

    public function testUnknownLocalProxyIsRefused(): void
    {
        // a reverse proxy on the same server makes every visitor look like 127.0.0.1
        $server = ['REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_FOR' => '198.51.100.7'];
        $this->assertFalse(DevSiteGate::isAllowed($server, ''));
        $this->assertFalse(DevSiteGate::isAllowed(['REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_REAL_IP' => '198.51.100.7'], ''));
        $this->assertFalse(DevSiteGate::isAllowed(['REMOTE_ADDR' => '127.0.0.1', 'HTTP_CF_CONNECTING_IP' => '198.51.100.7'], ''));
    }

    public function testTrustedProxyShowsTheRealVisitor(): void
    {
        $proxies = '127.0.0.1';
        // allowed visitor behind our proxy
        $server = ['REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_FOR' => '203.0.113.5'];
        $this->assertTrue(DevSiteGate::isAllowed($server, '203.0.113.5', $proxies));
        // stranger behind our proxy
        $server['HTTP_X_FORWARDED_FOR'] = '198.51.100.7';
        $this->assertFalse(DevSiteGate::isAllowed($server, '203.0.113.5', $proxies));
        // the visitor adds a faked entry at the start: only the entry our proxy added counts
        $server['HTTP_X_FORWARDED_FOR'] = '203.0.113.5, 198.51.100.7';
        $this->assertFalse(DevSiteGate::isAllowed($server, '203.0.113.5', $proxies));
        // two of our proxies in a chain
        $server['HTTP_X_FORWARDED_FOR'] = '203.0.113.5, 192.0.2.10';
        $this->assertTrue(DevSiteGate::isAllowed($server, '203.0.113.5', '127.0.0.1, 192.0.2.0/24'));
        // a garbage entry is refused
        $server['HTTP_X_FORWARDED_FOR'] = 'garbage';
        $this->assertFalse(DevSiteGate::isAllowed($server, '', $proxies));
        // a wildcard in the proxy list trusts nobody here
        $server = ['REMOTE_ADDR' => '198.51.100.7', 'HTTP_X_FORWARDED_FOR' => '127.0.0.1'];
        $this->assertFalse(DevSiteGate::isAllowed($server, '', '*'));
    }
}
