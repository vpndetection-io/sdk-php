<?php

declare(strict_types=1);

namespace VPNDetection\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use stdClass;
use VPNDetection\Client;
use VPNDetection\Options;

/**
 * A batch entry that is not a string is refused before anything is looked up or sent. On 5.2.1 an
 * array or an object was a raw `TypeError` ("Cannot access offset of type array on array"), and a
 * number, `null` or `true` went out as the address "1" or "", a float with a Deprecated notice.
 */
final class BatchEntryTest extends TestCase
{
    /** @return array<string, array{mixed}> */
    public static function entries(): array
    {
        return [
            'an array' => [[]],
            'an object' => [new stdClass()],
            'a float' => [1.5],
            'an int' => [1],
            'null' => [null],
            'true' => [true],
        ];
    }

    #[DataProvider('entries')]
    public function testAnEntryThatIsNoStringRefusesTheWholeBatchWithNothingSent(mixed $entry): void
    {
        $stub = new Stub(Stub::lookups([]));
        $client = new Client(new Options(httpClient: $stub->client, retries: 0));

        try {
            $client->lookupBatch(['9.9.9.1', $entry, '9.9.9.2']);
            self::fail('a batch with an entry that is no string was sent');
        } catch (InvalidArgumentException $e) {
            self::assertStringContainsString('each address must be a string', $e->getMessage());
        }
        self::assertSame([], $stub->calls);
    }

    public function testAGeneratorOfEntriesIsCheckedAsItIsRead(): void
    {
        $stub = new Stub(Stub::lookups([]));
        $client = new Client(new Options(httpClient: $stub->client, retries: 0));

        try {
            $client->lookupBatch((static function () {
                yield '9.9.9.1';
                yield 5;
            })());
            self::fail('a batch with an entry that is no string was sent');
        } catch (InvalidArgumentException) {
        }
        self::assertSame([], $stub->calls);
    }
}
