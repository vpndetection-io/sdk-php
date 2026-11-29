<?php

declare(strict_types=1);

namespace VPNDetection\Tests;

use PHPUnit\Framework\TestCase;
use ReflectionClass;
use VPNDetection\CapReachedException;
use VPNDetection\Client;
use VPNDetection\ErrorKind;
use VPNDetection\Options;
use VPNDetection\Result;
use VPNDetection\VPNDetectionException;

/**
 * A capped answer raises `CapReachedException`, a `VPNDetectionException` of the same kind, status,
 * retryability and `result`, from a lookup, `myIp`, a batch entry and a cache hit.
 */
final class CapReachedExceptionTest extends TestCase
{
    private const IP = '146.70.116.130';
    private const OTHER = '45.83.91.1';

    /** @return array<string, mixed> */
    private static function basics(string $ip, bool $capped): array
    {
        return [
            'ip' => $ip, 'is_relay' => false, 'is_tor' => false,
            'asn' => ['asn' => 9009, 'name' => 'M247 Europe SRL', 'domain' => 'm247global.com',
                'prefix' => '146.70.116.0/24', 'country' => 'US', 'rpki_status' => 'valid'],
            'cap_reached' => $capped,
        ];
    }

    public function testACappedLookupRaisesCapReachedException(): void
    {
        $stub = new Stub(Stub::lookups([self::IP => Stub::ok(self::basics(self::IP, true))]));
        $client = new Client(new Options(apiKey: 'k', cache: false, httpClient: $stub->client));

        $e = self::caught(static fn () => $client->lookup(self::IP));

        self::assertCapReached($e, 'lookup');
        self::assertCount(1, $stub->calls, 'never retried');
    }

    public function testACappedMyIpRaisesCapReachedException(): void
    {
        $stub = new Stub(['/myip' => Stub::ok(self::basics(self::IP, true))]);
        $client = new Client(new Options(apiKey: 'k', httpClient: $stub->client));

        $e = self::caught(static fn () => $client->myIp());

        self::assertCapReached($e, 'myIp');
        self::assertCount(1, $stub->calls, 'never retried');
    }

    public function testACappedBatchEntrysValueIsCapReachedExceptionAndTheRestAreAnswered(): void
    {
        $stub = self::batchStub();
        $client = new Client(new Options(apiKey: 'k', httpClient: $stub->client, retries: 3));

        $got = $client->lookupBatch([self::IP, self::OTHER]);

        self::assertSame([self::IP, self::OTHER], array_keys($got));
        self::assertCapReached($got[self::IP], 'a batch entry');
        self::assertInstanceOf(Result::class, $got[self::OTHER], 'the other entry is answered');
        self::assertCount(1, $stub->calls, 'never retried');
    }

    public function testACachedBatchEntryIsCapReachedExceptionAgainWithNoRequest(): void
    {
        $stub = self::batchStub();
        $client = new Client(new Options(apiKey: 'k', httpClient: $stub->client));
        $client->lookupBatch([self::IP, self::OTHER]);

        $got = $client->lookupBatch([self::IP, self::OTHER]);

        self::assertCapReached($got[self::IP], 'a cached batch entry');
        self::assertInstanceOf(Result::class, $got[self::OTHER], 'the other entry is answered');
        self::assertCount(1, $stub->calls, 'the second batch is served from the cache');
    }

    public function testACacheHitRaisesCapReachedExceptionAgainWithNoRequest(): void
    {
        $stub = new Stub(Stub::lookups([self::IP => Stub::ok(self::basics(self::IP, true))]));
        $client = new Client(new Options(apiKey: 'k', httpClient: $stub->client));
        self::caught(static fn () => $client->lookup(self::IP));

        $again = self::caught(static fn () => $client->lookup(self::IP));

        self::assertCapReached($again, 'the cache hit');
        self::assertCount(1, $stub->calls, 'the second call is served from the cache');
    }

    public function testAStoredCappedAnswerRaisesCapReachedExceptionFromAnotherClient(): void
    {
        $store = new ArrayStore();
        $first = new Stub(Stub::lookups([self::IP => Stub::ok(self::basics(self::IP, true))]));
        self::caught(static fn () => (new Client(new Options(
            apiKey: 'k', cacheStore: $store, httpClient: $first->client,
        )))->lookup(self::IP));

        $second = new Stub();
        $e = self::caught(static fn () => (new Client(new Options(
            apiKey: 'k', cacheStore: $store, httpClient: $second->client,
        )))->lookup(self::IP));

        self::assertCapReached($e, 'a stored answer');
        self::assertSame([], $second->calls);
    }

    public function testASpentAllowanceThatIsNotCappedStaysTheBareException(): void
    {
        $stub = new Stub(Stub::lookups([
            self::IP => ['status' => 429, 'body' => ['error' => 'request allowance exceeded']],
        ]));
        $client = new Client(new Options(cache: false, retries: 3, httpClient: $stub->client));

        $e = self::caught(static fn () => $client->lookup(self::IP));
        $entry = $client->lookupBatch([self::IP])[self::IP];

        self::assertSame(VPNDetectionException::class, $e::class);
        self::assertSame(ErrorKind::QuotaExceeded, $e->kind);
        self::assertSame(429, $e->status);
        self::assertNull($e->result);
        self::assertInstanceOf(VPNDetectionException::class, $entry);
        self::assertFalse($entry instanceof CapReachedException, 'a 429 is not a capped answer');
    }

    public function testItIsAFinalSubclassOfTheLibrarysException(): void
    {
        self::assertTrue(class_exists(CapReachedException::class), 'the class exists');
        self::assertTrue(is_subclass_of(CapReachedException::class, VPNDetectionException::class));
        self::assertTrue((new ReflectionClass(CapReachedException::class))->isFinal());
    }

    private static function batchStub(): Stub
    {
        return new Stub(Stub::lookups([
            self::IP => Stub::ok(self::basics(self::IP, true)),
            self::OTHER => Stub::ok(['ip' => self::OTHER, 'is_vpn' => true, 'cap_reached' => false]),
        ]));
    }

    private static function caught(callable $call): VPNDetectionException
    {
        try {
            $call();
        } catch (VPNDetectionException $e) {
            return $e;
        }
        self::fail('a capped answer raises');
    }

    /** What the answer raises, and that the base exception's catch still holds it. */
    private static function assertCapReached(mixed $e, string $where): void
    {
        self::assertInstanceOf(VPNDetectionException::class, $e, "{$where}: caught by the base exception's catch");
        self::assertTrue($e instanceof CapReachedException, "{$where}: it is a CapReachedException");
        self::assertSame(ErrorKind::QuotaExceeded, $e->kind, "{$where}: kind");
        self::assertFalse($e->isRetryable(), "{$where}: retryable");
        self::assertSame(200, $e->status, "{$where}: status");
        self::assertSame(
            "the organization's lookups with every field are used; this answer has the basics",
            $e->getMessage(),
            "{$where}: message",
        );
        self::assertInstanceOf(Result::class, $e->result, "{$where}: the answer is carried");
        self::assertTrue($e->result->capReached, "{$where}: the answer is the capped one");
        self::assertNull($e->result->isVpn, "{$where}: its is_vpn is absent");
        self::assertSame('M247 Europe SRL', $e->result->asn?->name, "{$where}: the basics");
    }
}
