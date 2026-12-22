<?php

declare(strict_types=1);

namespace Sunnysideup\SecurityBasics\Extensions;

use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPResponse_Exception;
use SilverStripe\Core\Extension;
use SilverStripe\Security\Security;

/**
 * Applied to LeftAndMain (and so to every ModelAdmin and CMS section).
 *
 * For an AJAX request, core's Security::permissionFailure() only sets a 403 and does not redirect.
 * ModelAdmin::init() assumes a redirect happened, so an AJAX request from someone who may not
 * view the admin section, with an unknown model in the URL, ends in a RuntimeException (HTTP 500).
 *
 * This answers such a request with the same 403 response core would send, before init() runs.
 * Normal (non-AJAX) requests are untouched: they still redirect to the login form.
 */
class AdminAjaxPermissionFailureExtension extends Extension
{
    public function onBeforeInit(): void
    {
        if (! Director::is_ajax()) {
            return;
        }

        $owner = $this->getOwner();
        if ($owner->canView()) {
            return;
        }

        throw new HTTPResponse_Exception(Security::permissionFailure($owner));
    }
}
