<?php

namespace dokuwiki\plugin\twofactorpasskey\test;

use DokuWikiTest;

require_once __DIR__ . '/../tools/check-release-dates.php';

/**
 * @group plugin_twofactorpasskey
 * @group plugins
 */
class ReleaseDatesTest extends DokuWikiTest
{
    public function testReleaseDatesMatch(): void
    {
        $this->assertNull(\checkReleaseDates(dirname(__DIR__)));
    }
}
