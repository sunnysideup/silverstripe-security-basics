<?php

declare(strict_types=1);

namespace Sunnysideup\SecurityBasics\Tests;

use ReflectionProperty;
use SilverStripe\Dev\SapphireTest;
use SilverStripe\ORM\DB;
use SilverStripe\Security\Group;
use SilverStripe\Security\Member;
use SilverStripe\Security\Validation\EntropyPasswordValidator;
use SilverStripe\Security\Validation\PasswordValidator;
use Sunnysideup\SecurityBasics\Api\DefaultAdminCleaner;

/**
 * Made-up members only. Needs a test database (SapphireTest creates one).
 */
class SecurityDefaultsTest extends SapphireTest
{
    protected $usesDatabase = true;

    public function testPasswordStrengthIsChecked(): void
    {
        // SapphireTest has its own Injector, so use the validator class the Injector entry in security.yml names
        $validator = EntropyPasswordValidator::create();
        $member = Member::create();

        $this->assertSame(2, EntropyPasswordValidator::config()->get('password_strength'));
        $this->assertSame(6, PasswordValidator::config()->get('historic_count'));

        // all four character types, but easy to guess
        $this->assertFalse($validator->validate('Password1!', $member)->isValid());
        $this->assertFalse($validator->validate('Abcdefg1!', $member)->isValid());
        $this->assertTrue($validator->validate('summer-winter-forest-river', $member)->isValid());
        $this->assertSame(6, $validator->getHistoricCount());
    }

    public function testLockOutIsNotWeakerThanCore(): void
    {
        $this->assertLessThanOrEqual(10, Member::config()->get('lock_out_after_incorrect_logins'));
        $this->assertGreaterThanOrEqual(15, Member::config()->get('lock_out_delay_mins'));
    }

    public function testOnlyRealDefaultAdminsAreRemoved(): void
    {
        $admins = Group::create(['Title' => 'Administrators', 'Code' => 'administrators']);
        $admins->write();
        $others = Group::create(['Title' => 'Others', 'Code' => 'others']);
        $others->write();

        // old default admin: administrators group, no password
        $old = $this->makeMember('old-default@example.invalid', 'Default Admin', '', $admins);
        // a visitor who renamed themselves, with a password, in no group
        $renamed = $this->makeMember('renamed@example.invalid', 'Default Admin', 'somehash', $others);
        // same name, no password, but not an administrator
        $notAdmin = $this->makeMember('not-admin@example.invalid', 'Default Admin', '', $others);
        // an administrator with a password and the same name
        $adminWithPassword = $this->makeMember('admin-pw@example.invalid', 'Default Admin', 'somehash', $admins);

        $has_run = new ReflectionProperty(DefaultAdminCleaner::class, 'has_run');
        $has_run->setValue(null, false);
        DefaultAdminCleaner::flush(true);

        $this->assertNull(Member::get_by_id($old->ID));
        $this->assertNotNull(Member::get_by_id($renamed->ID));
        $this->assertNotNull(Member::get_by_id($notAdmin->ID));
        $this->assertNotNull(Member::get_by_id($adminWithPassword->ID));
    }

    private function makeMember(string $email, string $firstName, string $passwordHash, Group $group): Member
    {
        $member = Member::create(['Email' => $email, 'FirstName' => $firstName]);
        $member->write();
        DB::prepared_query(
            'UPDATE "Member" SET "Password" = ? WHERE "ID" = ?',
            ['' === $passwordHash ? null : $passwordHash, $member->ID]
        );
        $member->Groups()->add($group);

        return Member::get_by_id($member->ID);
    }
}
