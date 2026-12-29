<?php

declare(strict_types=1);

namespace VPNDetection\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use stdClass;
use VPNDetection\Client;
use VPNDetection\ErrorKind;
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

    /** @return array<string, array{list<string>}> */
    public static function numberLines(): array
    {
        return [
            'zero' => [['0']],
            'zero and one' => [['0', '1']],
            'twelve' => [['12']],
            'out of order' => [['1', '0']],
        ];
    }

    /**
     * PHP keys a whole number's text as an integer, so a map of the lines 0, 1 and on is a list to
     * `json_encode`. Through 5.5.0 that is what `user_agents` was sent as.
     *
     * @param list<string> $lines
     */
    #[DataProvider('numberLines')]
    public function testALineThatIsAWholeNumberKeepsItsTextInTheRequestAndTheAnswers(array $lines): void
    {
        $stub = new Stub(Stub::lookups([]));
        $client = new Client(new Options(httpClient: $stub->client, retries: 0));

        $answers = $client->lookupBatch($lines, ['userAgents' => array_fill_keys($lines, 'curl/8.0')]);

        $body = (string) $stub->requests[0]->getBody();
        $sent = json_decode($body);
        self::assertSame($lines, $sent->ips, $body);
        self::assertInstanceOf(stdClass::class, $sent->user_agents, $body);
        self::assertSame(array_fill_keys($lines, 'curl/8.0'), (array) $sent->user_agents, $body);
        self::assertSame($lines, array_map(strval(...), array_keys($answers)));
        foreach ($lines as $line) {
            self::assertSame(ErrorKind::BadRequest, $answers[$line]->kind, $line);
        }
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
