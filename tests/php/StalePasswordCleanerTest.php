<?php

declare(strict_types=1);

namespace Sunnysideup\SecurityBasics\Tests;

use SilverStripe\Dev\SapphireTest;
use SilverStripe\ORM\DB;
use SilverStripe\Security\PasswordEncryptor;
use SilverStripe\Security\PasswordEncryptor_Blowfish;
use SilverStripe\Security\Security;
use Sunnysideup\SecurityBasics\Security\BlowfishRehashEncryptor;
use Sunnysideup\SecurityBasics\Security\StalePasswordCleaner;

/**
 * Made-up members only. Needs a test database (SapphireTest creates one).
 */
class StalePasswordCleanerTest extends SapphireTest
{
    protected $usesDatabase = true;

    protected function setUp(): void
    {
        parent::setUp();
        Security::config()->set('login_recording', true);
        StalePasswordCleaner::config()->set('dry_run', false);
    }

    public function testWeakHashesAreCleared(): void
    {
        $weak = $this->insertMember('weak@example.invalid', 'weakhash', 'sha1', '-1 month');
        $strong = $this->insertMember('strong@example.invalid', 'stronghash', 'blowfish', '-1 month');
        $this->insertHistory($weak, 'sha1', '-1 month');

        StalePasswordCleaner::create()->run();

        $this->assertSame('', $this->password($weak));
        $this->assertSame('blowfish', $this->algorithm($weak));
        $this->assertSame('stronghash', $this->password($strong));
        $this->assertSame(0, $this->historyCount($weak));
    }

    public function testStaleMembersAreClearedAndRecentOnesKept(): void
    {
        // history must be long enough for the 24 month rule to apply
        $this->insertAttempt(0, 'Failure', '-30 months');
        $stale = $this->insertMember('stale@example.invalid', 'hash', 'blowfish', '-30 months');
        $this->insertAttempt($stale, 'Success', '-25 months');
        $active = $this->insertMember('active@example.invalid', 'hash', 'blowfish', '-30 months');
        $this->insertAttempt($active, 'Success', '-10 months');
        $new = $this->insertMember('new@example.invalid', 'hash', 'blowfish', '-3 months');
        $failedOnly = $this->insertMember('failed@example.invalid', 'hash', 'blowfish', '-30 months');
        $this->insertAttempt($failedOnly, 'Failure', '-1 month');

        StalePasswordCleaner::create()->run();

        $this->assertSame('', $this->password($stale));
        $this->assertSame('hash', $this->password($active));
        $this->assertSame('hash', $this->password($new));
        $this->assertSame('', $this->password($failedOnly));
    }

    public function testNothingIsClearedWithoutEnoughHistory(): void
    {
        $this->insertAttempt(0, 'Failure', '-2 months');
        $old = $this->insertMember('old@example.invalid', 'hash', 'blowfish', '-30 months');

        StalePasswordCleaner::create()->run();

        $this->assertSame('hash', $this->password($old));
    }

    public function testDryRunChangesNothing(): void
    {
        StalePasswordCleaner::config()->set('dry_run', true);
        $weak = $this->insertMember('weak@example.invalid', 'weakhash', 'sha1', '-1 month');

        $result = StalePasswordCleaner::create()->run();

        $this->assertSame('weakhash', $this->password($weak));
        $this->assertSame(1, $result['counts']['weak']);
    }

    public function testEncryptorUpgradesLowCostHashOnCheck(): void
    {
        $encryptor = PasswordEncryptor::create_for_algorithm('blowfish');
        $this->assertInstanceOf(BlowfishRehashEncryptor::class, $encryptor);

        PasswordEncryptor_Blowfish::set_cost(10);
        $salt = $encryptor->salt('made-up-Pass-1!');
        $hash = $encryptor->encrypt('made-up-Pass-1!', $salt);
        PasswordEncryptor_Blowfish::set_cost(12);

        $id = $this->insertMember('rehash@example.invalid', $hash, 'blowfish', '-1 month', $salt);
        $member = \SilverStripe\Security\Member::get_by_id($id);

        $this->assertFalse($encryptor->check($hash, 'wrong-Password-9!', $salt, $member));
        $this->assertSame($hash, $this->password($id));

        $this->assertTrue($encryptor->check($hash, 'made-up-Pass-1!', $salt, $member));
        $this->assertStringStartsWith('$2y$12$', $this->password($id));
    }

    public function testPasswordHistoryCheckDoesNotReplaceCurrentPassword(): void
    {
        $encryptor = PasswordEncryptor::create_for_algorithm('blowfish');

        // the member's current password, at the current cost
        $currentSalt = $encryptor->salt('made-up-Current-1!');
        $currentHash = $encryptor->encrypt('made-up-Current-1!', $currentSalt);
        $id = $this->insertMember('history@example.invalid', $currentHash, 'blowfish', '-1 month', $currentSalt);
        $member = \SilverStripe\Security\Member::get_by_id($id);

        // an old password, at the old (lower) cost, as found in the password history
        PasswordEncryptor_Blowfish::set_cost(10);
        $oldSalt = $encryptor->salt('made-up-Old-1!');
        $oldHash = $encryptor->encrypt('made-up-Old-1!', $oldSalt);
        PasswordEncryptor_Blowfish::set_cost(12);

        // core passes the member in when it checks the history: the old password matches, but must not be stored
        $this->assertTrue($encryptor->check($oldHash, 'made-up-Old-1!', $oldSalt, $member));
        $this->assertSame($currentHash, $this->password($id));
        $this->assertTrue($encryptor->check($currentHash, 'made-up-Current-1!', $currentSalt, $member));
    }

    private function insertMember(string $email, string $password, string $algorithm, string $created, string $salt = 's'): int
    {
        $created = date('Y-m-d H:i:s', strtotime($created));
        DB::manipulate(['Member' => ['command' => 'insert', 'fields' => [
            'ClassName' => 'SilverStripe\\Security\\Member',
            'Created' => $created,
            'LastEdited' => $created,
            'Email' => $email,
            'Password' => $password,
            'Salt' => $salt,
            'PasswordEncryption' => $algorithm,
        ]]]);

        return (int) DB::get_generated_id('Member');
    }

    private function insertAttempt(int $memberID, string $status, string $when): void
    {
        $when = date('Y-m-d H:i:s', strtotime($when));
        DB::manipulate(['LoginAttempt' => ['command' => 'insert', 'fields' => [
            'ClassName' => 'SilverStripe\\Security\\LoginAttempt',
            'Created' => $when,
            'LastEdited' => $when,
            'Status' => $status,
            'MemberID' => $memberID,
        ]]]);
    }

    private function insertHistory(int $memberID, string $algorithm, string $when): void
    {
        $when = date('Y-m-d H:i:s', strtotime($when));
        DB::manipulate(['MemberPassword' => ['command' => 'insert', 'fields' => [
            'ClassName' => 'SilverStripe\\Security\\MemberPassword',
            'Created' => $when,
            'LastEdited' => $when,
            'Password' => 'x',
            'Salt' => 'x',
            'PasswordEncryption' => $algorithm,
            'MemberID' => $memberID,
        ]]]);
    }

    private function password(int $id): string
    {
        return (string) DB::query('SELECT "Password" FROM "Member" WHERE "ID" = ' . $id)->value();
    }

    private function algorithm(int $id): string
    {
        return (string) DB::query('SELECT "PasswordEncryption" FROM "Member" WHERE "ID" = ' . $id)->value();
    }

    private function historyCount(int $id): int
    {
        return (int) DB::query('SELECT COUNT(*) FROM "MemberPassword" WHERE "MemberID" = ' . $id)->value();
    }
}
