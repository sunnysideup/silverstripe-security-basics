<?php

declare(strict_types=1);

namespace Sunnysideup\SecurityBasics\Tests\Fake;

use SilverStripe\Admin\ModelAdmin;
use SilverStripe\Dev\TestOnly;
use SilverStripe\Security\Member;

class FakeModelAdmin extends ModelAdmin implements TestOnly
{
    private static $url_segment = 'security-basics-fake';

    private static $managed_models = [Member::class];
}
