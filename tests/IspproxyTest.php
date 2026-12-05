<?php

declare(strict_types=1);

namespace VPNDetection\Tests;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use VPNDetection\Client;
use VPNDetection\ErrorKind;
use VPNDetection\IspproxyDetail;
use VPNDetection\Options;
use VPNDetection\Result;
use VPNDetection\VPNDetectionException;

/**
 * ISP Proxy IP: `is_ispproxy` and `ispproxy` on a paid plan's answer. Its detail is its own shape
 * (`provider`, `provider_name`, `first_seen`, `last_seen`, `confidence`), with no `hits`,
 * `hits_days_pct` or `providers_num`.
 */
final class IspproxyTest extends TestCase
{
    private const DETAIL = [
        'provider' => 'brightdata', 'provider_name' => 'Bright Data',
        'first_seen' => '2026-08-11', 'last_seen' => '2026-09-02', 'confidence' => 'medium',
    ];

    public function testAFlaggedAddressReadsEveryMemberOfItsDetail(): void
    {
        $result = $this->lookup(['is_ispproxy' => true, 'ispproxy' => self::DETAIL]);

        self::assertTrue($result->isIspproxy);
        $detail = $result->ispproxy;
        self::assertInstanceOf(IspproxyDetail::class, $detail);
        self::assertFalse($detail->isEmpty());
        self::assertSame('brightdata', $detail->provider);
        self::assertSame('Bright Data', $detail->providerName);
        self::assertInstanceOf(DateTimeImmutable::class, $detail->firstSeen);
        self::assertSame('2026-08-11', $detail->firstSeen->format('Y-m-d'));
        self::assertSame('2026-09-02', $detail->lastSeen?->format('Y-m-d'));
        self::assertSame('medium', $detail->confidence);
        self::assertSame(self::DETAIL, $result->raw['ispproxy'], 'raw is the wire object');
        foreach (['hits', 'hitsDaysPct', 'providersNum'] as $member) {
            self::assertFalse(property_exists($detail, $member), "{$member} is no member of an ISP proxy's detail");
        }
    }

    public function testAnUnattributedAddressKeepsItsEmptyProvider(): void
    {
        $result = $this->lookup(['is_ispproxy' => true, 'ispproxy' => [...self::DETAIL, 'provider' => '', 'provider_name' => '']]);

        self::assertSame('', $result->ispproxy?->provider);
        self::assertSame('', $result->ispproxy?->providerName);
        self::assertFalse($result->ispproxy->isEmpty());
    }

    public function testAnUnflaggedAddressIsFalseWithAnEmptyDetail(): void
    {
        $result = $this->lookup(['is_ispproxy' => false, 'ispproxy' => new \stdClass()]);

        self::assertFalse($result->isIspproxy);
        self::assertNotNull($result->ispproxy);
        self::assertTrue($result->ispproxy->isEmpty());
    }

    public function testAnAnswerWithoutEitherMemberReadsThemAbsent(): void
    {
        $result = $this->lookup([]);

        self::assertNull($result->isIspproxy, 'absent is not false');
        self::assertNull($result->ispproxy, 'absent is not an empty object');
        self::assertArrayNotHasKey('is_ispproxy', $result->raw);
    }

    public function testABogonIsNotAnIspProxyAndCarriesTheEmptyDetail(): void
    {
        $stub = new Stub();
        $result = (new Client(new Options(httpClient: $stub->client)))->lookup('10.0.0.1');

        self::assertFalse($result->isIspproxy);
        self::assertTrue($result->ispproxy?->isEmpty());
        self::assertSame([], $stub->calls);
    }

    /** @return array<string, array{string}> */
    public static function otherConfidences(): array
    {
        return ['a word' => ['certain'], 'another case' => ['High'], 'empty' => ['']];
    }

    /** A value the API adds to the vocabulary comes back as served: the call never fails on it. */
    #[DataProvider('otherConfidences')]
    public function testAConfidenceOutsideTheThreeIsHandedBackAsServed(string $served): void
    {
        $result = $this->lookup(['is_ispproxy' => true, 'ispproxy' => [...self::DETAIL, 'confidence' => $served]]);

        self::assertSame($served, $result->ispproxy?->confidence);
        self::assertSame($served, $result->raw['ispproxy']['confidence']);
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function unreadable(): array
    {
        return [
            'is_ispproxy "true"' => [['is_ispproxy' => 'true']],
            'is_ispproxy 1' => [['is_ispproxy' => 1]],
            'ispproxy as a string' => [['ispproxy' => 'x']],
            'ispproxy as a list' => [['ispproxy' => ['x']]],
            'ispproxy.provider 1' => [['ispproxy' => [...self::DETAIL, 'provider' => 1]]],
            'ispproxy.confidence 1' => [['ispproxy' => [...self::DETAIL, 'confidence' => 1]]],
            'ispproxy.confidence a list' => [['ispproxy' => [...self::DETAIL, 'confidence' => ['high']]]],
            'ispproxy.first_seen "x"' => [['ispproxy' => [...self::DETAIL, 'first_seen' => 'x']]],
            'ispproxy.first_seen "tomorrow"' => [['ispproxy' => [...self::DETAIL, 'first_seen' => 'tomorrow']]],
            'ispproxy.first_seen 30 February' => [['ispproxy' => [...self::DETAIL, 'first_seen' => '2026-02-30']]],
            'ispproxy.last_seen with a time' => [['ispproxy' => [...self::DETAIL, 'last_seen' => '2026-09-02T10:00:00Z']]],
            'ispproxy.last_seen ending in a newline' => [['ispproxy' => [...self::DETAIL, 'last_seen' => "2026-09-02\n"]]],
            'ispproxy.last_seen 24:00' => [['ispproxy' => [...self::DETAIL, 'last_seen' => '2026-09-02T24:00:00Z']]],
        ];
    }

    /** @param array<string, mixed> $patch */
    #[DataProvider('unreadable')]
    public function testAMemberOfTheWrongTypeOrAMalformedDayIsARetriedServerError(array $patch): void
    {
        $stub = new Stub(['/9.9.9.9' => Stub::ok(['ip' => '9.9.9.9', 'is_vpn' => false, ...$patch])]);
        $client = new Client(new Options(apiKey: 'k', cache: false, retries: 2, httpClient: $stub->client));

        try {
            $answer = $client->lookup('9.9.9.9');
            self::fail('answered ' . json_encode($answer));
        } catch (VPNDetectionException $e) {
            self::assertSame(ErrorKind::ServerError, $e->kind);
            self::assertSame(200, $e->status);
        }
        self::assertCount(3, $stub->calls, 'retried like an outage');
    }

    public function testBuildingAResultByHandNeedsNeitherMember(): void
    {
        $result = new Result('9.9.9.9', false, false);
        self::assertNull($result->isIspproxy);
        self::assertNull($result->ispproxy);
        self::assertTrue((new IspproxyDetail())->isEmpty());

        // Every parameter a release before this one had keeps its place: the two new ones come last.
        $params = (new \ReflectionClass(Result::class))->getConstructor()?->getParameters() ?? [];
        $names = array_map(static fn (\ReflectionParameter $p): string => $p->getName(), $params);
        self::assertSame(['isIspproxy', 'ispproxy'], array_slice($names, -2));
        self::assertSame('userAgent', $names[count($names) - 3]);
        foreach (array_slice($params, -2) as $param) {
            self::assertTrue($param->isDefaultValueAvailable(), $param->getName());
        }
    }

    /** @param array<string, mixed> $body */
    private function lookup(array $body): Result
    {
        $stub = new Stub(['/9.9.9.9' => Stub::ok(['ip' => '9.9.9.9', 'is_vpn' => false, ...$body])]);
        $result = (new Client(new Options(apiKey: 'k', cache: false, httpClient: $stub->client)))->lookup('9.9.9.9');
        self::assertCount(1, $stub->calls, 'read at once');
        return $result;
    }
}
