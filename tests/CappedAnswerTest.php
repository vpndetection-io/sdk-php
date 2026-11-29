<?php

declare(strict_types=1);

namespace VPNDetection\Tests;

use PHPUnit\Framework\TestCase;
use VPNDetection\Client;
use VPNDetection\ErrorKind;
use VPNDetection\Options;
use VPNDetection\Result;
use VPNDetection\VpnDetail;
use VPNDetection\VPNDetectionException;

/**
 * What an answer with `cap_reached` true raises beyond the shared corpus's cases: from a PSR-16
 * store, past the retries, and never for an answer that is not capped.
 */
final class CappedAnswerTest extends TestCase
{
    private const IP = '146.70.116.130';

    /** @return array<string, mixed> */
    private static function basics(bool $capped): array
    {
        return [
            'ip' => self::IP, 'is_relay' => false, 'is_tor' => false,
            'asn' => ['asn' => 9009, 'name' => 'M247 Europe SRL', 'domain' => 'm247global.com',
                'prefix' => '146.70.116.0/24', 'country' => 'US', 'rpki_status' => 'valid'],
            'cap_reached' => $capped,
        ];
    }

    public function testAStoredCappedAnswerRaisesAgainFromAnotherClientWithNoRequest(): void
    {
        $store = new ArrayStore();
        $first = new Stub(Stub::lookups([self::IP => Stub::ok(self::basics(true))]));
        $this->expectRaised(new Client(new Options(apiKey: 'k', cacheStore: $store, httpClient: $first->client)));

        $second = new Stub();
        $again = $this->expectRaised(new Client(new Options(apiKey: 'k', cacheStore: $store, httpClient: $second->client)));

        self::assertCount(1, $first->calls);
        self::assertSame([], $second->calls, 'the stored answer is read, not fetched again');
        self::assertSame('M247 Europe SRL', $again->result?->asn?->name, 'the stored answer is the basics');
    }

    public function testACappedAnswerIsNeverRetriedWhateverTheClientsRetries(): void
    {
        $stub = new Stub(Stub::lookups([self::IP => Stub::ok(self::basics(true))]));
        $client = new Client(new Options(apiKey: 'k', cache: false, retries: 5, httpClient: $stub->client));

        $this->expectRaised($client);
        $this->expectRaised($client);

        self::assertCount(2, $stub->calls, 'one request per call, none retried');
    }

    public function testAnAnswerThatIsNotCappedNeverRaises(): void
    {
        $stub = new Stub(Stub::lookups([self::IP => Stub::ok(self::basics(false))]));
        $client = new Client(new Options(apiKey: 'k', httpClient: $stub->client));

        self::assertFalse($client->lookup(self::IP)->capReached);
        self::assertInstanceOf(Result::class, $client->lookupBatch([self::IP])[self::IP]);
        self::assertInstanceOf(Result::class, $client->lookup('10.0.0.1'), 'a bogon is answered locally');
    }

    public function testAKeylessAnswerWithoutTheFlagNeverRaises(): void
    {
        $body = self::basics(false);
        unset($body['cap_reached']);
        $stub = new Stub(Stub::lookups([self::IP => Stub::ok($body)]));

        $result = (new Client(new Options(httpClient: $stub->client)))->lookup(self::IP);

        self::assertNull($result->capReached);
    }

    public function testTheMembersTheMajorDropsAreGone(): void
    {
        self::assertFalse(property_exists(Result::class, 'trialExpired'), 'trialExpired');
        self::assertFalse(property_exists(VpnDetail::class, 'method'), 'vpn.method');
        self::assertFalse(class_exists('VPNDetection\Internal\Api\AuthorizationApi'), 'the generated Authorization class');
    }

    private function expectRaised(Client $client): VPNDetectionException
    {
        try {
            $client->lookup(self::IP);
        } catch (VPNDetectionException $e) {
            self::assertSame(ErrorKind::QuotaExceeded, $e->kind);
            self::assertFalse($e->isRetryable());
            self::assertSame(200, $e->status);
            self::assertTrue($e->result?->capReached);
            return $e;
        }
        self::fail('a capped answer raises');
    }
}
