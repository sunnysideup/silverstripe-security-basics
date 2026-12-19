<?php

declare(strict_types=1);

namespace Sunnysideup\SecurityBasics\Extensions;

use SilverStripe\ORM\DataExtension;
use Sunnysideup\SecurityBasics\Api\DefaultAdminCleaner;

/**
 * Removes stale default admins on dev/build, so that it also works
 * after a database has been copied from another environment.
 */
class CleanDefaultAdminMemberExtension extends DataExtension
{
    public function requireDefaultRecords()
    {
        DefaultAdminCleaner::flush(true);
    }
}
