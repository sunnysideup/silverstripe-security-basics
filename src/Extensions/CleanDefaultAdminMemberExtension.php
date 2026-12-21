<?php

declare(strict_types=1);

namespace Sunnysideup\SecurityBasics\Extensions;

use SilverStripe\Core\Extension;
use SilverStripe\Security\Member;
use Sunnysideup\SecurityBasics\Api\DefaultAdminCleaner;

/**
 * Removes stale default admins on dev/build, so that it also works
 * after a database has been copied from another environment.
 *
 * @extends Extension<Member>
 */
class CleanDefaultAdminMemberExtension extends Extension
{
    public function onRequireDefaultRecords(): void
    {
        DefaultAdminCleaner::flush(true);
    }
}
