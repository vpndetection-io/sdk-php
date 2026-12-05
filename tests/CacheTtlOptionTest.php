<?php

declare(strict_types=1);

namespace VPNDetection\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use VPNDetection\Client;
use VPNDetection\Middleware\Core;
use VPNDetection\Middleware\Options as MiddlewareOptions;
use VPNDetection\Options;

/**
 * A TTL that cannot bound the cache is refused when the client is built. NaN passed the `<= 0`
 * guard, since it fails every comparison, so entries never expired and a capped answer lost its
 * minute; INF kept them forever in memory but became one second in a PSR-16 store, as did 1e300,
 * whose `(int) ceil()` wraps to 0 (measured on 5.2.0).
 */
final class CacheTtlOptionTest extends TestCase
{
    /** @return array<string, array{float}> */
    public static function refused(): array
    {
        return [
            'NaN' => [NAN],
            'infinity' => [INF],
            'negative infinity' => [-INF],
            'zero' => [0.0],
            'negative' => [-1.0],
            'just past 9e15' => [9.1e15],
            '1e300' => [1e300],
        ];
    }

    #[DataProvider('refused')]
    public function testATtlNoCacheCanBoundIsRefusedWhereTheClientIsBuilt(float $ttl): void
    {
        $stub = new Stub(Stub::lookups([]));
        foreach (['memory' => null, 'store' => new ArrayStore()] as $where => $store) {
            try {
                new Client(new Options(cacheTtlSeconds: $ttl, cacheStore: $store, httpClient: $stub->client));
                self::fail("the {$where} cache took a TTL of {$ttl}");
            } catch (InvalidArgumentException $e) {
                self::assertStringContainsString('cacheTtlSeconds', $e->getMessage(), $where);
            }
        }
        self::assertCount(0, $stub->calls);
    }

    /** @return array<string, array{float}> */
    public static function accepted(): array
    {
        return ['a millisecond' => [0.001], 'the default' => [3600.0], 'a year' => [31_536_000.0], 'the ceiling' => [9e15]];
    }

    #[DataProvider('accepted')]
    public function testAFiniteTtlIsKept(float $ttl): void
    {
        $store = new ArrayStore();
        $stub = new Stub(Stub::lookups(['9.9.9.9' => Stub::ok(['ip' => '9.9.9.9', 'is_vpn' => false])]));

        (new Client(new Options(cacheTtlSeconds: $ttl, cacheStore: $store, httpClient: $stub->client)))->lookup('9.9.9.9');

        self::assertSame([max(1, (int) ceil($ttl))], $store->ttls);
    }

    /** The middleware's own float reaches `Options` too, so it is refused as its client is built. */
    public function testTheMiddlewaresTimeoutIsRefusedWhenItsClientIsBuilt(): void
    {
        foreach ([NAN, INF, 1e300] as $bad) {
            try {
                new Core(new MiddlewareOptions(timeout: $bad), static fn (mixed $request): ?string => null);
                self::fail("the middleware took timeout {$bad}");
            } catch (InvalidArgumentException $e) {
                self::assertStringContainsString('timeout', $e->getMessage());
            }
        }
    }
}
