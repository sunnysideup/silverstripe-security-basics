<?php

declare(strict_types=1);

namespace Sunnysideup\SecurityBasics\Tests;

use SilverStripe\Dev\FunctionalTest;
use Sunnysideup\SecurityBasics\Tests\Fake\FakeModelAdmin;

class AdminAjaxPermissionFailureTest extends FunctionalTest
{
    protected static $extra_controllers = [FakeModelAdmin::class];

    private const AJAX = ['X-Requested-With' => 'XMLHttpRequest'];

    public function testLoggedOutAjaxWithUnknownModelGets403NotException(): void
    {
        $response = $this->get('admin/security-basics-fake/Not-A-Model', null, self::AJAX);

        $this->assertSame(403, $response->getStatusCode());
    }

    public function testLoggedOutAjaxWithKnownModelGets403(): void
    {
        $response = $this->get('admin/security-basics-fake', null, self::AJAX);

        $this->assertSame(403, $response->getStatusCode());
    }

    public function testLoggedOutNormalRequestStillRedirectsToLogin(): void
    {
        $this->autoFollowRedirection = false;
        $response = $this->get('admin/security-basics-fake/Not-A-Model');

        $this->assertSame(302, $response->getStatusCode());
        $this->assertStringContainsString('Security/login', (string) $response->getHeader('Location'));
    }
}
