<?php

declare(strict_types=1);

namespace Sunnysideup\SecurityBasics\Extensions;

use SilverStripe\Control\Director;
use SilverStripe\Core\Extension;
use SilverStripe\ORM\DB;
use SilverStripe\Security\Member;
use Sunnysideup\SecurityBasics\Security\StalePasswordCleaner;

/**
 * Runs StalePasswordCleaner on dev/build, for sites that have no daily task.
 * Skipped on dev environments, so a local copy of a database keeps the passwords developers use.
 *
 * @extends Extension<Member>
 */
class StalePasswordsMemberExtension extends Extension
{
    public function onRequireDefaultRecords(): void
    {
        if (Director::isDev() || ! StalePasswordCleaner::config()->get('run_on_dev_build')) {
            return;
        }
        $result = StalePasswordCleaner::create()->run();
        foreach ($result['messages'] as $message) {
            DB::alteration_message($message, 'changed');
        }
    }
}
