<?php

namespace Trafiklab\Gtfs;

use PHPUnit\Framework\TestCase;
use Trafiklab\Gtfs\Model\GtfsArchive;
use ZipArchive;

/**
 * Feeds with unusual content must give the same result on every PHP version.
 */
class GtfsArchiveContentTest extends TestCase
{
    private const FILES = [
        'agency.txt' => "agency_id,agency_name\n1,Example Agency\n",
        'routes.txt' => "route_id,route_short_name\nR1,1\nR2,2\n",
        'trips.txt' => "route_id,service_id,trip_id\nR1,S1,T1\n",
    ];

    private string $path = '';
    private ?GtfsArchive $archive = null;

    protected function setUp(): void
    {
        $this->path = sys_get_temp_dir() . '/gtfs-content-' . bin2hex(random_bytes(6)) . '.zip';
    }

    protected function tearDown(): void
    {
        $this->archive?->deleteUncompressedFiles();
        unlink($this->path);
    }

    public function testFilesAfterADamagedFileAreStillRead()
    {
        $this->zip(self::FILES);
        // Damage the first file: its content no longer matches its checksum.
        $bytes = file_get_contents($this->path);
        file_put_contents($this->path, str_replace('Example Agency', 'Example Agenda', $bytes));

        $this->archive = GtfsArchive::createFromPath($this->path);

        self::assertCount(2, $this->archive->getRoutesFile()->getRoutes());
        self::assertCount(1, $this->archive->getTripsFile()->getTrips());
    }

    public function testFilesAfterAFileWithAPasswordAreNotRead()
    {
        $this->zip(self::FILES, 'routes.txt');

        $this->archive = GtfsArchive::createFromPath($this->path);

        $folder = substr($this->path, 0, -4);
        self::assertFileExists($folder . '/agency.txt');
        self::assertFileDoesNotExist($folder . '/trips.txt');
    }

    public function testTheFirstOfTwoFilesWithTheSameNameIsRead()
    {
        $this->zip(self::FILES + ['routez.txt' => "route_id,route_short_name\nR3,3\n"]);
        // ZipArchive does not write the same name twice, so rename the second file afterwards.
        $bytes = file_get_contents($this->path);
        file_put_contents($this->path, str_replace('routez.txt', 'routes.txt', $bytes));

        $this->archive = GtfsArchive::createFromPath($this->path);
        $ids = array_map(fn ($route) => $route->getRouteId(), $this->archive->getRoutesFile()->getRoutes());

        self::assertSame(['R1', 'R2'], array_values($ids));
    }

    public function testQuotesAndBackslashesInAValue()
    {
        $this->zip(['routes.txt' => "route_id,route_short_name,route_long_name\n"
            . "R1,1,\"Main \"\"Express\"\", North\"\n"
            . 'R2,2,"Depot \"North\" gate"' . "\n"]);

        $this->archive = GtfsArchive::createFromPath($this->path);
        $names = array_map(fn ($route) => $route->getRouteLongName(), $this->archive->getRoutesFile()->getRoutes());

        self::assertSame(['Main "Express", North', 'Depot \"North\" gate'], array_values($names));
    }

    public function testAStopTimeWithoutAStop()
    {
        $this->zip(['stop_times.txt' => "trip_id,arrival_time,departure_time,stop_sequence\nT1,08:00:00,08:00:00,1\n"]);

        $this->archive = GtfsArchive::createFromPath($this->path);

        self::assertCount(1, $this->archive->getStopTimesFile()->getStopTimes());
        self::assertCount(1, $this->archive->getStopTimesFile()->getStopTimesForStop(''));
    }

    private function zip(array $files, ?string $withPassword = null): void
    {
        $zip = new ZipArchive();
        $zip->open($this->path, ZipArchive::CREATE);
        foreach ($files as $name => $content) {
            $zip->addFromString($name, $content);
            $zip->setCompressionName($name, ZipArchive::CM_STORE);
        }
        if ($withPassword !== null) {
            $zip->setEncryptionName($withPassword, ZipArchive::EM_AES_256, 'password');
        }
        $zip->close();
    }
}
