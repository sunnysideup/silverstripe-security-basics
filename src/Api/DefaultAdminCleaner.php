<?php

declare(strict_types=1);

namespace Sunnysideup\SecurityBasics\Api;

use Exception;
use SilverStripe\Core\Environment;
use SilverStripe\Core\Flushable;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\ORM\DB;
use SilverStripe\Security\DefaultAdminService;
use SilverStripe\Security\Member;

/**
 * Deletes old "Default Admin" members (the current default admin, from SS_DEFAULT_ADMIN_*, is kept).
 * A database copied from another environment can hold default admins with a different username and password.
 *
 * A default admin is recognised by all three of: the first name core gives it, membership of the administrators
 * group and no stored password (it logs in with the .env credentials). That way a visitor who edits their own
 * first name to "Default Admin" can not get their account (or anyone else's) removed.
 *
 * Runs automatically:
 * - on dev/build, via CleanDefaultAdminMemberExtension (live deployments run dev/build);
 * - on every flush from the command line (Flushable).
 * Both are triggered several times per build, so it only runs once per process (after a successful run).
 */
class DefaultAdminCleaner implements Flushable
{
    private static bool $has_run = false;

    public static function flush(bool $force = false): void
    {
        if (! $force && ! Environment::isCli()) {
            return;
        }
        if (self::$has_run) {
            return;
        }

        try {
            $count = static::clearDefaultAdmin();
            // only after success: an early flush on a new database may fail, dev/build then retries
            self::$has_run = true;
            DB::alteration_message(
                $count . ' old default admin(s) removed',
                $count > 0 ? 'deleted' : 'unchanged'
            );
        } catch (Exception $exception) {
            // do nothing, just log it. Do a dev/build from the front-end if this keeps happening.
            error_log('Error clearing default admin: ' . $exception->getMessage());
        }
    }

    protected static function clearDefaultAdmin(): int
    {
        $service = Injector::inst()->get(DefaultAdminService::class);
        $currentDefaultAdmin = $service->findOrCreateDefaultAdmin();
        $excludeId = $currentDefaultAdmin instanceof Member ? $currentDefaultAdmin->ID : 0;

        $count = 0;
        $admins = Member::get()
            ->filter(['FirstName' => ['Default Admin', 'DefaultAdmin'], 'Groups.Code' => 'administrators'])
            ->where('COALESCE("Member"."Password", \'\') = \'\'')
            ->exclude(['ID' => $excludeId]);
        foreach ($admins as $member) {
            $member->delete();
            ++$count;
        }

        return $count;
    }
}
