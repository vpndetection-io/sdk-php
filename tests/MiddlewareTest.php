<?php

declare(strict_types=1);

namespace VPNDetection\Tests;

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Psr\SimpleCache\CacheInterface;
use VPNDetection\Client;
use VPNDetection\ErrorKind;
use VPNDetection\Middleware\Condition;
use VPNDetection\Middleware\Core;
use VPNDetection\Middleware\Lookup;
use VPNDetection\Middleware\Options as MwOptions;
use VPNDetection\Middleware\RequestView;
use VPNDetection\Middleware\Selectors;
use VPNDetection\Options;
use VPNDetection\Result;
use VPNDetection\VPNDetectionException;

/**
 * The middleware half of the shared conformance corpus, plus the PHP-specific parts.
 *
 * This SDK is camelCase throughout, so a condition written here says `isVpn` and
 * `hitsDaysPct` while the corpus says `is_vpn` and `hits_days_pct`. The rename is a
 * general snake-to-camel rather than a lookup table, which is why a nested member
 * needs no entry of its own.
 */
final class MiddlewareTest extends TestCase
{
    private const PUBLIC_IP = '45.83.91.1';

    /** @return array<string, mixed> */
    private static function corpus(): array
    {
        /** @var array<string, mixed> $data */
        $data = json_decode(
            (string) file_get_contents(__DIR__ . '/../testdata/testdata.json'),
            true,
            512,
            JSON_THROW_ON_ERROR
        );
        return $data['middleware'];
    }

    /** Turn the corpus's wire names into this SDK's idiom, at every depth. */
    private static function toIdiom(mixed $value): mixed
    {
        if (!is_array($value)) {
            return $value;
        }
        if (array_is_list($value)) {
            return array_map([self::class, 'toIdiom'], $value);
        }
        $out = [];
        foreach ($value as $key => $entry) {
            $camel = lcfirst(str_replace('_', '', ucwords((string) $key, '_')));
            $out[$camel] = self::toIdiom($entry);
        }
        return $out;
    }

    /** @param array<string, mixed> $body */
    private static function serving(array $body, int $status = 200): Stub
    {
        $ip = $body['ip'] ?? self::PUBLIC_IP;
        return new Stub(Stub::lookups([$ip => ['status' => $status, 'body' => $body]]));
    }

    private static function client(Stub $stub): Client
    {
        return new Client(new Options(cache: false, retries: 0, httpClient: $stub->client));
    }

    private static function selectors(): Selectors
    {
        return new Selectors(fn (Req $request): RequestView => new RequestView(
            header: fn (string $name): ?string => $request->headers[strtolower($name)] ?? null,
            frameworkIp: fn (): ?string => $request->ip,
        ));
    }

    private static function core(MwOptions $options): Core
    {
        return new Core($options, self::selectors()->default());
    }

    public function testCorpusConditions(): void
    {
        // Decoded with objects too, so a detail served as `{}` is not sent as `[]`.
        $wire = json_decode(
            (string) file_get_contents(__DIR__ . '/../testdata/testdata.json'),
            false,
            512,
            JSON_THROW_ON_ERROR
        )->middleware->conditions;
        foreach (self::corpus()['conditions'] as $i => $case) {
            $why = "{$case['name']}: {$case['why']}";
            $result = isset($case['bogon'])
                ? (new Client(new Options()))->lookup($case['bogon'])
                : self::client(self::serving((array) $wire[$i]->body))->lookup($case['body']['ip']);

            /** @var array<mixed> $condition */
            $condition = self::toIdiom($case['condition']);
            self::assertSame(
                $case['expect']['blocked'],
                Condition::matches($condition, $result),
                $why
            );

            $missing = Condition::missingMembers($condition, $result);
            sort($missing);
            $want = array_map(
                static fn (string $m): string => lcfirst(str_replace('_', '', ucwords($m, '_'))),
                $case['expect']['missing']
            );
            sort($want);
            self::assertSame($want, $missing, $why);
        }
    }

    public function testCorpusRefusesAConditionThatConstrainsNothing(): void
    {
        foreach (self::corpus()['invalidConditions'] as $case) {
            $refused = false;
            try {
                self::core(new MwOptions(blockCondition: self::toIdiom($case['condition'])));
            } catch (\InvalidArgumentException $e) {
                $refused = str_contains($e->getMessage(), 'constrains nothing');
            }
            self::assertTrue($refused, "{$case['name']}: {$case['why']}");
        }
    }

    public function testFilteringAListKeepsItsConditionsAndTheirAlternatives(): void
    {
        $stub = self::serving(['ip' => self::PUBLIC_IP, 'is_vpn' => true, 'is_tor' => false]);
        $conditions = array_filter([['isTor' => true], null, ['isVpn' => true]]);
        $result = self::client($stub)->lookup(self::PUBLIC_IP);
        self::assertSame(['/' . self::PUBLIC_IP], $stub->calls);
        self::assertTrue(Condition::matches($conditions, $result));
        self::assertSame([], Condition::missingMembers($conditions, $result));
        self::assertTrue(Condition::matches(['isVpn' => array_filter([null, true])], $result));
        self::assertSame([], Condition::missingMembers(['isVpn' => [1 => true]], $result));
        self::assertFalse(Condition::matches([2 => ['isTor' => true]], $result));
    }

    public function testFilteringAListCannotHideAConditionThatConstrainsNothing(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('constrains nothing');
        self::core(new MwOptions(blockCondition: [2 => ['isVpn' => true], 4 => ['isTor' => false]]));
    }

    public function testAnEntryOfAnAnyOfListThatNamesNothingIsIgnored(): void
    {
        $result = self::client(self::serving([
            'ip' => self::PUBLIC_IP,
            'is_vpn' => false,
            'vpn' => ['provider' => 'nordvpn'],
        ]))->lookup(self::PUBLIC_IP);

        self::assertFalse(Condition::matches(['isVpn' => [true, false]], $result));
        self::assertFalse(Condition::matches(['isRelay' => [true, null]], $result), 'an absent member');
        self::assertFalse(Condition::matches(['vpn' => [['provider' => false], ['provider' => 'zzz']]], $result));
        self::assertFalse(Condition::matches(['vpn' => ['provider' => [null, 'zzz']]], $result));
        self::assertTrue(Condition::matches(['vpn' => ['provider' => [false, 'nordvpn']]], $result));
    }

    /** @return array<string, array{0: array<mixed>}> */
    public static function entriesThatAreNoCondition(): array
    {
        return [
            'a flag named with no value' => [['isVpn']],
            'a filtered flag with no value' => [[1 => 'isVpn']],
            'a bare true' => [[true]],
            'a name beside a condition' => [[['isVpn' => true], 'isTor']],
            'a true beside a condition' => [[['isTor' => true], true]],
            'a list in a list' => [[[['isVpn' => true]]]],
        ];
    }

    /** @param array<mixed> $condition */
    #[DataProvider('entriesThatAreNoCondition')]
    public function testAnEntryOfTheListThatIsNoConditionIsRefusedWhenBuilt(array $condition): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('each entry of a list of block conditions must be a condition');
        self::core(new MwOptions(blockCondition: $condition));
    }

    public function testATimeoutOrRetryCountOfNullIsTheDefault(): void
    {
        $options = new MwOptions(apiKey: 'k', timeout: null, retries: null);

        self::assertSame([2.5, 0], [$options->timeout, $options->retries]);
        self::assertSame(2.5, json_decode((string) json_encode($options), true)['timeout']);
        self::core($options);
        $set = new MwOptions(timeout: 1.5, retries: 3);
        self::assertSame([1.5, 3], [$set->timeout, $set->retries]);
    }

    /** @return array<string, array{0: array<mixed>, 1: string}> A condition, and the path its refusal names. */
    public static function unusableBounds(): array
    {
        return [
            'gte NaN' => [['asn' => ['asn' => ['gte' => NAN]]], 'blockCondition.asn.asn.gte must be a number, got NAN'],
            'gt NaN' => [['asn' => ['asn' => ['gt' => NAN]]], 'blockCondition.asn.asn.gt must be a number, got NAN'],
            'lte NaN' => [['asn' => ['asn' => ['lte' => NAN]]], 'blockCondition.asn.asn.lte must be a number, got NAN'],
            'lt NaN' => [['asn' => ['asn' => ['lt' => NAN]]], 'blockCondition.asn.asn.lt must be a number, got NAN'],
            'NaN beside a number' => [
                ['asn' => ['asn' => ['gte' => 1, 'lt' => NAN]]],
                'blockCondition.asn.asn.lt must be a number, got NAN',
            ],
            'a string limit' => [
                ['asn' => ['asn' => ['gte' => '5']]],
                'blockCondition.asn.asn.gte must be a number, got string',
            ],
            'a word limit' => [
                ['asn' => ['asn' => ['gte' => 'abc']]],
                'blockCondition.asn.asn.gte must be a number, got string',
            ],
            'a list limit' => [
                ['asn' => ['asn' => ['lte' => [1]]]],
                'blockCondition.asn.asn.lte must be a number, got array',
            ],
            'a bool limit' => [
                ['asn' => ['asn' => ['gt' => true]]],
                'blockCondition.asn.asn.gt must be a number, got bool',
            ],
            'an object limit' => [
                ['asn' => ['asn' => ['lt' => new \stdClass()]]],
                'blockCondition.asn.asn.lt must be a number, got stdClass',
            ],
            'a bound with no limit' => [
                ['asn' => ['asn' => ['gte' => null]]],
                'blockCondition.asn.asn is a bound with no limit',
            ],
            'a bound with only unset limits' => [
                ['resproxy' => ['hits' => ['gte' => null, 'lt' => null]], 'isResproxy' => true],
                'blockCondition.resproxy.hits is a bound with no limit',
            ],
            'NaN among any-of bounds' => [
                ['asn' => ['asn' => [['lt' => 5], ['gte' => NAN]]]],
                'blockCondition.asn.asn.gte must be a number, got NAN',
            ],
            'NaN in the second of a list of conditions' => [
                [['isVpn' => true], ['asn' => ['asn' => ['gte' => NAN]]]],
                'blockCondition.asn.asn.gte must be a number, got NAN',
            ],
        ];
    }

    /** @param array<mixed> $condition */
    #[DataProvider('unusableBounds')]
    public function testABoundNoAnswerCanBeComparedWithIsRefusedWhenBuilt(array $condition, string $refusal): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage($refusal);
        self::core(new MwOptions(blockCondition: $condition));
    }

    public function testABoundWithRealLimitsStillBuildsAndBlocksByTheAnswer(): void
    {
        $answer = fn (): Client => self::client(self::serving([
            'ip' => self::PUBLIC_IP,
            'is_vpn' => false,
            'asn' => [
                'asn' => 9009, 'name' => 'M247 Europe SRL', 'domain' => 'm247global.com',
                'prefix' => '146.70.116.0/24', 'country' => 'US', 'rpki_status' => 'valid',
            ],
        ]));
        $blocks = static fn (array $condition): ?bool => self::core(new MwOptions(
            client: $answer(),
            blockCondition: $condition,
        ))->evaluate(new Req())?->blocked;

        self::assertTrue($blocks(['asn' => ['asn' => ['gte' => 9009]]]));
        self::assertTrue($blocks(['asn' => ['asn' => ['gte' => 1.5, 'lt' => 10000]]]));
        self::assertTrue($blocks(['asn' => ['asn' => ['gte' => null, 'lte' => 9009]]]), 'a null limit is unset');
        self::assertTrue($blocks(['asn' => ['asn' => ['lt' => INF]]]));
        self::assertFalse($blocks(['asn' => ['asn' => ['gt' => 9009]]]));
        self::assertFalse($blocks(['asn' => ['asn' => ['gte' => INF]]]));
        self::assertFalse($blocks(['asn' => ['asn' => [['gte' => 9010], ['lt' => 9009]]]]));
    }

    public function testEnrichesWithoutBlockingWhenNoConditionIsConfigured(): void
    {
        $stub = self::serving(['ip' => self::PUBLIC_IP, 'is_vpn' => true]);
        $core = self::core(new MwOptions(
            client: self::client($stub),
            ipSelector: fn (Req $r): string => self::PUBLIC_IP,
        ));
        $lookup = $core->evaluate(new Req());
        self::assertNotNull($lookup);
        self::assertFalse($lookup->blocked);
        self::assertTrue($lookup->result?->isVpn);
        self::assertSame(self::PUBLIC_IP, $lookup->ip);
    }

    public function testSkipClaimsTheRequest(): void
    {
        $stub = self::serving(['ip' => self::PUBLIC_IP, 'is_vpn' => true]);
        $core = self::core(new MwOptions(
            client: self::client($stub),
            skip: fn (Req $r): bool => true,
        ));
        self::assertNull($core->evaluate(new Req()));
        self::assertSame([], $stub->calls);
    }

    public function testFailsOpenOnALookupErrorAndClosedOnlyWhenAsked(): void
    {
        $failing = self::client(self::serving(['ip' => self::PUBLIC_IP, 'rc' => 'boom'], 500));
        $open = self::core(new MwOptions(
            client: $failing,
            ipSelector: fn (Req $r): string => self::PUBLIC_IP,
            blockCondition: ['isVpn' => true],
        ));
        $lookup = $open->evaluate(new Req());
        self::assertNotNull($lookup);
        self::assertFalse($lookup->blocked);
        self::assertInstanceOf(VPNDetectionException::class, $lookup->error);
        self::assertNull($lookup->result);

        $closed = self::core(new MwOptions(
            client: $failing,
            ipSelector: fn (Req $r): string => self::PUBLIC_IP,
            blockCondition: ['isVpn' => true],
            failClosed: true,
        ));
        self::assertTrue($closed->evaluate(new Req())?->blocked);
    }

    /** A condition on `isBot`, or on the bot's `verified`, blocks a served bot and passes a human. */
    public function testABlockConditionOnIsBotBlocksABotFromAPublicPeer(): void
    {
        $bot = [
            'ip' => self::PUBLIC_IP, 'is_vpn' => false, 'is_bot' => true,
            'bot' => ['provider' => 'google', 'provider_name' => 'Google', 'agents' => ['Googlebot'],
                'categories' => ['search_engine'], 'verified' => true, 'identity' => 'verified',
                'verified_by' => 'list', 'confidence' => 'high', 'first_seen' => '2026-11-21',
                'last_seen' => '2026-11-21'],
        ];
        $human = ['ip' => self::PUBLIC_IP, 'is_vpn' => false, 'is_bot' => false, 'bot' => new \stdClass()];
        foreach ([['isBot' => true], ['bot' => ['verified' => true]]] as $condition) {
            foreach ([[$bot, true], [$human, false]] as [$body, $blocked]) {
                $stub = self::serving($body);
                $core = self::core(new MwOptions(
                    client: self::client($stub),
                    ipSelector: fn (Req $r): string => self::PUBLIC_IP,
                    blockCondition: $condition,
                ));
                $lookup = $core->evaluate(new Req());
                $why = json_encode($condition) . ($blocked ? ' on a bot' : ' on a human');
                self::assertNotNull($lookup, $why);
                self::assertNull($lookup->error, $why);
                self::assertSame($blocked, $lookup->blocked, $why);
                self::assertSame(['/' . self::PUBLIC_IP], $stub->calls, "{$why}: the peer was looked up");
            }
        }
    }

    /** A condition on `isIspproxy`, or on the detail's `confidence`, blocks a served ISP proxy and passes any other. */
    public function testABlockConditionOnIsIspproxyBlocksAnIspProxyFromAPublicPeer(): void
    {
        $proxy = [
            'ip' => self::PUBLIC_IP, 'is_vpn' => false, 'is_ispproxy' => true,
            'ispproxy' => ['provider' => 'brightdata', 'provider_name' => 'Bright Data',
                'first_seen' => '2026-12-01', 'last_seen' => '2026-12-03', 'confidence' => 'medium'],
        ];
        $other = ['ip' => self::PUBLIC_IP, 'is_vpn' => false, 'is_ispproxy' => false, 'ispproxy' => new \stdClass()];
        foreach ([['isIspproxy' => true], ['ispproxy' => ['confidence' => ['high', 'medium']]]] as $condition) {
            foreach ([[$proxy, true], [$other, false]] as [$body, $blocked]) {
                $stub = self::serving($body);
                $warned = [];
                $core = self::core(new MwOptions(
                    client: self::client($stub),
                    ipSelector: fn (Req $r): string => self::PUBLIC_IP,
                    blockCondition: $condition,
                    onWarn: function (string $m) use (&$warned): void {
                        $warned[] = $m;
                    },
                ));
                $lookup = $core->evaluate(new Req());
                $why = json_encode($condition) . ($blocked ? ' on an ISP proxy' : ' on any other');
                self::assertNotNull($lookup, $why);
                self::assertNull($lookup->error, $why);
                self::assertSame($blocked, $lookup->blocked, $why);
                self::assertSame([], $warned, "{$why}: no plan gap");
                self::assertSame(['/' . self::PUBLIC_IP], $stub->calls, "{$why}: the peer was looked up");
            }
        }
    }

    /**
     * The free plan leaves out the AS's `type`, which `Asn` reads as null, and `isBot`: a condition on
     * either is a plan gap, reported by its path, and never matches, a stored answer's included.
     * The same condition on an answer that serves them blocks.
     */
    public function testAMemberTheAnswerLeavesOutIsReportedAsAPlanGapAndNeverMatches(): void
    {
        $asn = [
            'asn' => 9009, 'name' => 'M247 Europe SRL', 'domain' => 'm247global.com',
            'prefix' => '146.70.116.0/24', 'country' => 'US', 'rpki_status' => 'valid',
        ];
        $free = ['ip' => self::PUBLIC_IP, 'is_vpn' => false, 'asn' => $asn];
        $paid = ['ip' => self::PUBLIC_IP, 'is_vpn' => false, 'is_bot' => true, 'asn' => [...$asn, 'type' => 'hosting']];
        $cases = [
            'asn.type' => [['asn' => ['type' => ['hosting', 'business']]], 'blockCondition names asn.type,'],
            "asn.type ''" => [['asn' => ['type' => ['', 'hosting']]], 'blockCondition names asn.type,'],
            'isBot' => [['isBot' => true], 'blockCondition names isBot,'],
        ];
        $store = new ArrayStore();
        foreach ($cases as $name => [$condition, $message]) {
            foreach ([false, true] as $stored) {
                self::forgetWarnings($store);
                $warnings = [];
                $core = self::core(new MwOptions(
                    client: new Client(new Options(
                        cacheStore: $store,
                        retries: 0,
                        httpClient: ($stored ? new Stub() : self::serving($free))->client,
                    )),
                    ipSelector: fn (Req $r): string => self::PUBLIC_IP,
                    blockCondition: $condition,
                    onWarn: function (string $m) use (&$warnings): void {
                        $warnings[] = $m;
                    },
                ));
                $why = $name . ($stored ? ' on a stored answer' : '');
                $lookup = $core->evaluate(new Req());
                self::assertNull($lookup?->error, $why);
                self::assertFalse($lookup->blocked, $why);
                self::assertCount(1, $warnings, $why);
                self::assertStringContainsString($message, $warnings[0], $why);
            }
            $store->clear();

            $warnings = [];
            $core = self::core(new MwOptions(
                client: self::client(self::serving($paid)),
                ipSelector: fn (Req $r): string => self::PUBLIC_IP,
                blockCondition: $condition,
                onWarn: function (string $m) use (&$warnings): void {
                    $warnings[] = $m;
                },
            ));
            self::assertTrue($core->evaluate(new Req())?->blocked, "{$name} on an answer that serves it");
            self::assertSame([], $warnings, "{$name} on an answer that serves it");
        }
        self::assertNull((self::client(self::serving($free))->lookup(self::PUBLIC_IP))->asn?->type);
    }

    /**
     * An answer that leaves out `is_vpn`, which `Result` reads as null: a condition on it is a plan
     * gap, reported as `isVpn`, and never matches, a stored answer's included. The same condition
     * on an answer that serves it blocks, and an `is_vpn` served false is a real answer, no gap.
     */
    public function testAnIsVpnTheAnswerLeavesOutIsReportedAsAPlanGapAndNeverMatches(): void
    {
        $basics = [
            'ip' => self::PUBLIC_IP, 'is_relay' => false, 'is_tor' => false,
        ];
        $conditions = [
            'isVpn' => ['isVpn' => true],
            'isVpn among others' => [['isVpn' => true], ['isTor' => true]],
        ];
        $store = new ArrayStore();
        foreach ($conditions as $name => $condition) {
            foreach ([false, true] as $stored) {
                self::forgetWarnings($store);
                $warnings = [];
                $core = self::core(new MwOptions(
                    client: new Client(new Options(
                        cacheStore: $store,
                        retries: 0,
                        httpClient: ($stored ? new Stub() : self::serving($basics))->client,
                    )),
                    ipSelector: fn (Req $r): string => self::PUBLIC_IP,
                    blockCondition: $condition,
                    onWarn: function (string $m) use (&$warnings): void {
                        $warnings[] = $m;
                    },
                ));
                $why = $name . ($stored ? ' on a stored answer' : '');
                $lookup = $core->evaluate(new Req());
                self::assertNull($lookup?->error, $why);
                self::assertFalse($lookup->blocked, $why);
                self::assertNull($lookup->result?->isVpn, $why);
                self::assertCount(1, $warnings, $why);
                self::assertStringContainsString('blockCondition names isVpn,', $warnings[0], $why);
            }
            $store->clear();
        }

        foreach ([true, false] as $served) {
            $warnings = [];
            $core = self::core(new MwOptions(
                client: self::client(self::serving([...$basics, 'is_vpn' => $served])),
                ipSelector: fn (Req $r): string => self::PUBLIC_IP,
                blockCondition: ['isVpn' => true],
                onWarn: function (string $m) use (&$warnings): void {
                    $warnings[] = $m;
                },
            ));
            self::assertSame($served, $core->evaluate(new Req())?->blocked, 'an is_vpn served ' . json_encode($served));
            self::assertSame([], $warnings, 'an is_vpn served ' . json_encode($served));
        }
    }

    /**
     * A capped lookup is a failed lookup: the request passes with nothing attached and no condition
     * evaluated (one on a member the basics lack would throw under `onMissingField: throw`),
     * `failClosed` refuses it, and an error-level message naming quota_exceeded goes out at most
     * once a minute per core. A request that is not capped logs nothing.
     */
    public function testACappedLookupIsAFailedLookupLoggedAtErrorLevelOnceAMinute(): void
    {
        $case = self::corpus()['capped'];
        $expect = $case['expect'];
        $capped = (array) json_decode(
            (string) file_get_contents(__DIR__ . '/../testdata/testdata.json'),
            false,
            512,
            JSON_THROW_ON_ERROR
        )->middleware->capped->body;
        /** @var array<mixed> $condition */
        $condition = self::toIdiom($case['condition']);

        foreach ([false, true] as $failClosed) {
            $logged = [];
            $warned = [];
            $stub = self::serving($capped);
            $core = self::core(new MwOptions(
                client: new Client(new Options(cache: false, retries: 3, httpClient: $stub->client)),
                ipSelector: fn (Req $r): string => '146.70.116.130',
                blockCondition: $condition,
                failClosed: $failClosed,
                onMissingField: 'throw',
                onWarn: function (string $m) use (&$warned): void {
                    $warned[] = $m;
                },
                onError: function (string $m) use (&$logged): void {
                    $logged[] = $m;
                },
            ));
            $now = 1_000_000.0;
            (new \ReflectionProperty(Core::class, 'clock'))->setValue($core, static function () use (&$now): float {
                return $now;
            });
            $why = $failClosed ? 'failClosed' : 'fail open';

            $lookup = $core->evaluate(new Req());

            self::assertNotNull($lookup, $why);
            self::assertSame(
                !$expect[$failClosed ? 'failClosed' : 'failOpen']['passes'],
                $lookup->blocked,
                "{$why}: blocked",
            );
            self::assertNull($lookup->result, "{$why}: nothing is attached");
            self::assertSame($expect['failOpen']['attached'], $lookup->result !== null, "{$why}: attached");
            self::assertSame('quota_exceeded', $lookup->error?->kind->value, $why);
            self::assertTrue($lookup->error?->result?->capReached, "{$why}: the error carries the answer");
            self::assertCount(1, $stub->calls, "{$why}: a capped answer is never retried");
            self::assertSame([], $warned, "{$why}: nothing is a warning");
            self::assertCount(1, $logged, "{$why}: one error-level message");
            self::assertStringContainsString($expect['log']['names'], $logged[0], $why);

            // Within the minute, any number of capped requests log nothing more.
            $now += $expect['log']['atMostPerSeconds'] - 1;
            for ($i = 0; $i < 5; $i++) {
                self::assertSame($failClosed, $core->evaluate(new Req())?->blocked, $why);
            }
            self::assertCount(1, $logged, "{$why}: at most once a minute");

            $now += 1;
            $core->evaluate(new Req());
            self::assertCount(2, $logged, "{$why}: a minute on, it says so again");
        }
    }

    /**
     * A key past its quota is refused with a `429` `quota_exceeded`, no `Retry-After` and no answer to
     * carry: the same failed lookup as a capped one. The request passes with nothing attached and no
     * condition evaluated, `failClosed` refuses it, and an error-level message naming quota_exceeded
     * goes out at most once a minute per core, however many requests are refused.
     */
    public function testASpentQuotaIsAFailedLookupLoggedAtErrorLevelOnceAMinute(): void
    {
        $case = self::corpus()['quotaSpent'];
        $expect = $case['expect'];
        self::assertSame(429, $case['status']);
        self::assertSame([], $case['headers'], 'a spent quota carries no Retry-After');
        /** @var array<mixed> $condition */
        $condition = self::toIdiom($case['condition']);

        foreach ([false, true] as $failClosed) {
            $logged = [];
            $warned = [];
            $stub = new Stub(Stub::lookups(['146.70.116.130' => [
                'status' => $case['status'], 'headers' => $case['headers'], 'body' => $case['body'],
            ]]));
            $core = self::core(new MwOptions(
                client: new Client(new Options(cache: false, retries: 3, httpClient: $stub->client)),
                ipSelector: fn (Req $r): string => '146.70.116.130',
                blockCondition: $condition,
                failClosed: $failClosed,
                onMissingField: 'throw',
                onWarn: function (string $m) use (&$warned): void {
                    $warned[] = $m;
                },
                onError: function (string $m) use (&$logged): void {
                    $logged[] = $m;
                },
            ));
            $now = 1_000_000.0;
            (new \ReflectionProperty(Core::class, 'clock'))->setValue($core, static function () use (&$now): float {
                return $now;
            });
            $why = $failClosed ? 'failClosed' : 'fail open';

            $lookup = $core->evaluate(new Req());

            self::assertNotNull($lookup, $why);
            self::assertSame(
                !$expect[$failClosed ? 'failClosed' : 'failOpen']['passes'],
                $lookup->blocked,
                "{$why}: blocked",
            );
            self::assertNull($lookup->result, "{$why}: nothing is attached");
            self::assertSame($expect['failOpen']['attached'], $lookup->result !== null, "{$why}: attached");
            self::assertSame('quota_exceeded', $lookup->error?->kind->value, $why);
            self::assertNull($lookup->error?->result, "{$why}: a spent quota carries no answer");
            self::assertCount(1, $stub->calls, "{$why}: a spent quota is never retried");
            self::assertSame([], $warned, "{$why}: nothing is a warning");
            self::assertCount(1, $logged, "{$why}: one error-level message");
            self::assertStringContainsString($expect['log']['names'], $logged[0], $why);

            // Within the minute, any number of refused requests log nothing more.
            $now += $expect['log']['atMostPerSeconds'] - 1;
            for ($i = 0; $i < 5; $i++) {
                self::assertSame($failClosed, $core->evaluate(new Req())?->blocked, $why);
            }
            self::assertCount(1, $logged, "{$why}: at most once a minute");

            $now += 1;
            $core->evaluate(new Req());
            self::assertCount(2, $logged, "{$why}: a minute on, it says so again");
        }
    }

    /** A capped answer and a spent quota are one limiter: a minute holds one message between them. */
    public function testACappedAnswerAndASpentQuotaShareTheOnceAMinuteLimit(): void
    {
        $corpus = json_decode(
            (string) file_get_contents(__DIR__ . '/../testdata/testdata.json'),
            false,
            512,
            JSON_THROW_ON_ERROR
        )->middleware;
        $capped = ['status' => 200, 'body' => (array) $corpus->capped->body];
        $spent = ['status' => 429, 'headers' => (array) $corpus->quotaSpent->headers, 'body' => (array) $corpus->quotaSpent->body];

        foreach (['capped first' => [$capped, $spent], 'spent first' => [$spent, $capped]] as $why => [$first, $second]) {
            $logged = [];
            $stub = new Stub(Stub::lookups(['146.70.116.130' => [$first, $second]]));
            $core = self::core(new MwOptions(
                client: new Client(new Options(cache: false, retries: 0, httpClient: $stub->client)),
                ipSelector: fn (Req $r): string => '146.70.116.130',
                blockCondition: ['isVpn' => true],
                onError: function (string $m) use (&$logged): void {
                    $logged[] = $m;
                },
            ));
            $now = 1_000_000.0;
            (new \ReflectionProperty(Core::class, 'clock'))->setValue($core, static function () use (&$now): float {
                return $now;
            });

            $core->evaluate(new Req());
            $now += 30;
            $core->evaluate(new Req());

            self::assertCount(2, $stub->calls, $why);
            self::assertCount(1, $logged, "{$why}: the two never log twice in a minute");

            $now += 30;
            $core->evaluate(new Req());
            self::assertCount(2, $logged, "{$why}: a minute after the first, it says so again");
        }
    }

    /** The hour passing, as far as the warnings a store holds are concerned: its answers stay. */
    private static function forgetWarnings(ArrayStore $store): void
    {
        foreach (array_keys($store->values) as $key) {
            if (str_starts_with($key, 'vpndetection.warned.')) {
                $store->delete($key);
            }
        }
    }

    private const SPENT_IP = '146.70.116.130';

    /**
     * One request as PHP-FPM, mod_php and the built-in server serve it: a core, and a client under it, built
     * afresh over the framework's one PSR-16 store, against an API whose key is past its quota.
     *
     * @param list<string> $logged
     */
    private static function spentQuotaRequest(Stub $origin, ArrayStore $store, array &$logged): ?Lookup
    {
        return self::core(new MwOptions(
            client: new Client(new Options(retries: 0, cacheStore: $store, httpClient: $origin->client)),
            ipSelector: fn (Req $r): string => self::SPENT_IP,
            blockCondition: ['isVpn' => true],
            onError: function (string $m) use (&$logged): void {
                $logged[] = $m;
            },
        ))->evaluate(new Req());
    }

    private static function spentQuotaOrigin(): Stub
    {
        $case = self::corpus()['quotaSpent'];
        return new Stub(Stub::lookups([self::SPENT_IP => [
            'status' => $case['status'], 'headers' => $case['headers'], 'body' => $case['body'],
        ]]));
    }

    /**
     * Each request builds its own core, so a bound kept in the core is a bound of one request: six requests
     * wrote six lines. The client's PSR-16 store, the framework's cache in an adapter, holds it across them,
     * for the minute, and another minute is another line.
     */
    public function testASpentQuotaIsLoggedOnceAMinuteAcrossRequestsThroughTheClientsStore(): void
    {
        $store = new ArrayStore();
        $origin = self::spentQuotaOrigin();
        $logged = [];

        foreach ([1, 2, 3] as $n) {
            $lookup = self::spentQuotaRequest($origin, $store, $logged);
            self::assertSame('quota_exceeded', $lookup?->error?->kind->value, "request {$n}");
            self::assertFalse($lookup->blocked, "request {$n}: it fails open");
        }

        self::assertCount(3, $origin->calls, 'every request asked the API');
        self::assertCount(1, $logged, 'three requests, one line');
        self::assertStringContainsString('quota_exceeded', $logged[0]);
        self::assertSame(['vpndetection.quota_logged' => 60], $store->ttlByKey, 'one namespaced key, held a minute');

        // The key lapsing is the minute passing: the next request says so again, and only the next.
        $store->delete('vpndetection.quota_logged');
        self::spentQuotaRequest($origin, $store, $logged);
        self::spentQuotaRequest($origin, $store, $logged);
        self::assertCount(2, $logged, 'a minute on, it says so again once');
    }

    /** A store that is down, or keeps nothing, never breaks a request or silences the line: each core says so once. */
    public function testAStoreThatFailsLeavesTheQuotaLogToTheCore(): void
    {
        foreach (['down' => 'failing', 'keeps nothing' => 'refusing'] as $why => $flag) {
            $store = new ArrayStore();
            $store->{$flag} = true;
            $origin = self::spentQuotaOrigin();
            $logged = [];

            foreach ([1, 2, 3] as $n) {
                $lookup = self::spentQuotaRequest($origin, $store, $logged);
                self::assertSame('quota_exceeded', $lookup?->error?->kind->value, "{$why}: request {$n}");
            }
            self::assertCount(3, $logged, "{$why}: each request, a core of its own, says so");

            $core = self::core(new MwOptions(
                client: new Client(new Options(retries: 0, cacheStore: $store, httpClient: $origin->client)),
                ipSelector: fn (Req $r): string => self::SPENT_IP,
                onError: function (string $m) use (&$logged): void {
                    $logged[] = $m;
                },
            ));
            foreach ([1, 2, 3] as $n) {
                $core->evaluate(new Req());
            }
            self::assertCount(4, $logged, "{$why}: one core says so once, whatever the store does");
        }
    }

    /**
     * A misconfiguration is the same on every request and every request builds its own core, so a warning kept
     * in the core was given on every request. The client's PSR-16 store holds each message for an hour.
     */
    public function testAWarningIsGivenOnceAnHourAcrossRequestsThroughTheClientsStore(): void
    {
        $store = new ArrayStore();
        $origin = self::serving(['ip' => self::PUBLIC_IP, 'is_vpn' => true]);
        $warnings = [];
        $request = static function (string $ip) use ($store, $origin, &$warnings): ?Lookup {
            return self::core(new MwOptions(
                client: new Client(new Options(retries: 0, cacheStore: $store, httpClient: $origin->client)),
                ipSelector: fn (Req $r): string => $ip,
                blockCondition: ['isHosting' => true],
                onWarn: function (string $m) use (&$warnings): void {
                    $warnings[] = $m;
                },
            ))->evaluate(new Req());
        };
        $warned = static fn (): array => array_filter(
            $store->ttlByKey,
            static fn (string $key): bool => str_starts_with($key, 'vpndetection.warned.'),
            ARRAY_FILTER_USE_KEY,
        );

        foreach ([1, 2, 3] as $n) {
            self::assertNotNull($request(self::PUBLIC_IP), "request {$n}");
        }
        self::assertCount(1, $warnings, 'three requests, one warning');
        self::assertStringContainsString('isHosting', $warnings[0]);
        self::assertSame([3600], array_values($warned()), 'held an hour');

        // Another message is another warning, once.
        $request('10.0.0.7');
        $request('10.0.0.7');
        self::assertCount(2, $warnings);
        self::assertStringContainsString('not a public address', $warnings[1]);
        self::assertCount(2, $warned());
        foreach (array_keys($warned()) as $key) {
            self::assertMatchesRegularExpression('/^vpndetection\.warned\.[0-9a-f]{40}$/', $key);
        }

        // The keys lapsing is the hour passing: each warns again, once.
        self::forgetWarnings($store);
        $request(self::PUBLIC_IP);
        $request(self::PUBLIC_IP);
        self::assertCount(3, $warnings, 'an hour on, it warns again');
    }

    /** A store that is down, or keeps nothing, never breaks a request or silences a warning: each core warns once. */
    public function testAStoreThatFailsLeavesTheWarningsToTheCore(): void
    {
        foreach (['down' => 'failing', 'keeps nothing' => 'refusing'] as $why => $flag) {
            $store = new ArrayStore();
            $store->{$flag} = true;
            $origin = self::serving(['ip' => self::PUBLIC_IP, 'is_vpn' => true]);
            $warnings = [];
            $core = static function () use ($store, $origin, &$warnings): Core {
                return self::core(new MwOptions(
                    client: new Client(new Options(retries: 0, cacheStore: $store, httpClient: $origin->client)),
                    ipSelector: fn (Req $r): string => self::PUBLIC_IP,
                    blockCondition: ['isHosting' => true],
                    onWarn: function (string $m) use (&$warnings): void {
                        $warnings[] = $m;
                    },
                ));
            };

            foreach ([1, 2, 3] as $n) {
                self::assertNotNull($core()->evaluate(new Req()), "{$why}: request {$n}");
            }
            self::assertCount(3, $warnings, "{$why}: each request, a core of its own, warns");

            $one = $core();
            $one->evaluate(new Req());
            $one->evaluate(new Req());
            self::assertCount(4, $warnings, "{$why}: one core warns once, whatever the store does");
        }
    }

    /** A throttle is a `429` too, told apart by its `Retry-After`: it is not a spent quota, so it logs nothing. */
    public function testAThrottledLookupLogsNothingAtErrorLevel(): void
    {
        $logged = [];
        $stub = new Stub(Stub::lookups(['146.70.116.130' => [
            'status' => 429, 'headers' => ['Retry-After' => '1'], 'body' => ['error' => 'slow down'],
        ]]));
        $core = self::core(new MwOptions(
            client: self::client($stub),
            ipSelector: fn (Req $r): string => '146.70.116.130',
            blockCondition: ['isVpn' => true],
            onError: function (string $m) use (&$logged): void {
                $logged[] = $m;
            },
        ));

        $lookup = $core->evaluate(new Req());

        self::assertSame('rate_limited', $lookup?->error?->kind->value);
        self::assertSame([], $logged);
    }

    // Nor a refused key, which is an error of its own.
    public function testALookupThatIsNotAQuotaFailureLogsNothingAtErrorLevel(): void
    {
        foreach ([
            'a full answer' => [200, ['ip' => '146.70.116.130', 'is_vpn' => false, 'cap_reached' => false]],
            'a keyless answer' => [200, ['ip' => '146.70.116.130', 'is_vpn' => false]],
            'an outage' => [500, ['error' => 'boom']],
            'a bad request' => [400, ['error' => 'not a valid IP address']],
        ] as $why => [$status, $body]) {
            $logged = [];
            $core = self::core(new MwOptions(
                client: self::client(self::serving($body, $status)),
                ipSelector: fn (Req $r): string => '146.70.116.130',
                blockCondition: ['isVpn' => true],
                onError: function (string $m) use (&$logged): void {
                    $logged[] = $m;
                },
            ));

            self::assertNotNull($core->evaluate(new Req()), $why);
            self::assertSame([], $logged, $why);
        }
    }

    public function testAPrivateClientAddressWarnsOnceAndNeverReachesTheNetwork(): void
    {
        $stub = self::serving(['ip' => '10.0.0.7', 'is_vpn' => true]);
        $warnings = [];
        $core = self::core(new MwOptions(
            client: self::client($stub),
            blockCondition: ['isVpn' => true],
            onWarn: function (string $m) use (&$warnings): void {
                $warnings[] = $m;
            },
        ));
        foreach ([1, 2] as $_) {
            $lookup = $core->evaluate(new Req([], '10.0.0.7'));
            self::assertFalse($lookup?->blocked);
            self::assertTrue($lookup?->result?->isBogon);
        }
        self::assertCount(1, $warnings, 'a per-request warning is an outage of its own');
        self::assertStringContainsString('not a public address', $warnings[0]);
    }

    public function testTheNonPublicAddressWarningIsGivenOnceWhateverTheAddress(): void
    {
        $case = self::corpus()['bogonWarning'];
        $stub = self::serving(['ip' => self::PUBLIC_IP, 'is_vpn' => true]);
        $warnings = [];
        $core = self::core(new MwOptions(
            client: self::client($stub),
            ipSelector: self::selectors()->header('X-Client-IP'),
            blockCondition: ['isHosting' => true],
            onWarn: function (string $m) use (&$warnings): void {
                $warnings[] = $m;
            },
        ));

        foreach ($case['ips'] as $ip) {
            self::assertTrue($core->evaluate(new Req(['x-client-ip' => $ip]))?->result?->isBogon, $ip);
        }
        self::assertSame([], $stub->calls);
        self::assertCount($case['warnings'], $warnings, $case['why']);
        self::assertStringContainsString("as {$case['ips'][0]}, which is not a public address", $warnings[0]);

        $core->evaluate(new Req(['x-client-ip' => self::PUBLIC_IP]));
        self::assertCount($case['warnings'] + 1, $warnings, 'a warning of another kind still comes out');
        self::assertStringContainsString('isHosting', $warnings[$case['warnings']]);
    }

    public function testCoresSharingAStoreWarnOfANonPublicAddressOnceWhateverTheAddress(): void
    {
        $store = new ArrayStore();
        $stub = new Stub();
        $warnings = [];
        foreach (['10.0.0.1', '10.0.0.2', 'fd00::7'] as $ip) {
            self::core(new MwOptions(
                client: new Client(new Options(cacheStore: $store, httpClient: $stub->client)),
                ipSelector: fn (Req $r): string => $ip,
                onWarn: function (string $m) use (&$warnings): void {
                    $warnings[] = $m;
                },
            ))->evaluate(new Req());
        }

        self::assertCount(1, $warnings);
        self::assertStringContainsString('10.0.0.1', $warnings[0]);
        self::assertCount(1, $store->values);
        self::assertMatchesRegularExpression('/^vpndetection\.warned\.[0-9a-f]{40}$/', array_key_first($store->values));
    }

    /** A zone is any text at all, so a header a visitor writes could otherwise put its own words in the log. */
    public function testTheNonPublicAddressWarningNamesAZonedAddressWithoutItsZone(): void
    {
        $warnings = [];
        $lookup = self::core(new MwOptions(
            client: self::client(new Stub()),
            ipSelector: self::selectors()->header('X-Client-IP'),
            onWarn: function (string $m) use (&$warnings): void {
                $warnings[] = $m;
            },
        ))->evaluate(new Req(['x-client-ip' => "fe80::1%\x1b[2J forged log text"]));

        self::assertTrue($lookup?->result?->isBogon);
        self::assertCount(1, $warnings);
        self::assertStringContainsString('as fe80::1, which is not a public address', $warnings[0]);
        self::assertStringNotContainsString('forged', $warnings[0]);
    }

    public function testAMissingMemberWarnsOnceOrThrowsOnRequest(): void
    {
        $free = self::client(self::serving(['ip' => self::PUBLIC_IP, 'is_vpn' => true]));
        $warnings = [];
        $warned = self::core(new MwOptions(
            client: $free,
            ipSelector: fn (Req $r): string => self::PUBLIC_IP,
            blockCondition: ['isHosting' => true],
            onWarn: function (string $m) use (&$warnings): void {
                $warnings[] = $m;
            },
        ));
        $warned->evaluate(new Req());
        $warned->evaluate(new Req());
        self::assertCount(1, $warnings);
        self::assertStringContainsString('isHosting', $warnings[0]);

        $strict = self::core(new MwOptions(
            client: $free,
            ipSelector: fn (Req $r): string => self::PUBLIC_IP,
            blockCondition: ['isHosting' => true],
            onMissingField: 'throw',
        ));
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessageMatches('/does not include/');
        $strict->evaluate(new Req());
    }

    public function testSelectorsReadWhatTheySayTheyRead(): void
    {
        $selectors = self::selectors();
        $request = new Req(['x-forwarded-for' => '203.0.113.9, 70.41.3.18, 150.172.238.178'], '10.0.0.1');

        self::assertSame('10.0.0.1', ($selectors->default())($request));
        self::assertSame('203.0.113.9', ($selectors->xff())($request));
        self::assertSame('150.172.238.178', ($selectors->xff(1))($request));
        self::assertSame('70.41.3.18', ($selectors->xff(2))($request));
        self::assertSame('10.0.0.1', ($selectors->header('CF-Connecting-IP'))($request));

        $cf = new Req(['cf-connecting-ip' => '198.51.100.4'], '10.0.0.1');
        self::assertSame('198.51.100.4', ($selectors->header('CF-Connecting-IP'))($cf));
        self::assertSame('10.0.0.1', ($selectors->xff())(new Req([], '10.0.0.1')));
    }

    /** A proxy may write a visitor's address with its port, whichever selector reads it. */
    public function testAnAddressWrittenWithItsPortIsReadWithoutIt(): void
    {
        $section = self::corpus()['forwardedPort'];
        /** @var array<mixed> $condition */
        $condition = self::toIdiom($section['condition']);
        $selectors = self::selectors();
        foreach ($section['cases'] as $case) {
            ['address' => $address, 'asked' => $asked] = $case;
            foreach ([
                'default' => [$selectors->default(), new Req([], $address)],
                'header' => [$selectors->header('X-Client-Address'), new Req(['x-client-address' => $address])],
                'xff' => [$selectors->xff(), new Req(['x-forwarded-for' => "{$address}, 10.0.0.1"])],
                'a selector of its own' => [static fn (Req $r): string => " {$address} ", new Req()],
            ] as $name => [$selector, $request]) {
                $why = "{$case['name']}, {$name}";
                $stub = new Stub(Stub::lookups([$asked => Stub::ok(['ip' => $asked, 'is_vpn' => true])]));
                $core = new Core(new MwOptions(
                    client: self::client($stub),
                    ipSelector: $selector,
                    blockCondition: $condition,
                ), $selectors->default());

                $lookup = $core->evaluate($request);

                self::assertSame($section['expect']['blocked'], $lookup?->blocked, $why);
                self::assertCount($section['expect']['requests'], $stub->calls, $why);
                self::assertSame("/{$asked}", $stub->calls[0], $why);
                self::assertSame($asked, $lookup?->ip, $why);
            }
        }

        $private = $section['private'];
        $stub = new Stub();
        $warnings = [];
        $core = self::core(new MwOptions(
            client: self::client($stub),
            blockCondition: $condition,
            onWarn: function (string $m) use (&$warnings): void {
                $warnings[] = $m;
            },
        ));
        $lookup = $core->evaluate(new Req([], $private['address']));

        self::assertSame($private['names'], $lookup?->ip);
        self::assertCount($private['requests'], $stub->calls);
        self::assertCount($private['warnings'], $warnings);
        self::assertStringContainsString("as {$private['names']}, which is not a public address", $warnings[0]);
    }

    public function testAnythingElseARequestCarriesIsReadAsItStands(): void
    {
        $stub = new Stub();
        foreach ([
            '45.83.91.1:',
            '45.83.91.1:123456',
            '45.83.91.1:http',
            "45.83.91.1:\u{0661}",
            '999.1.1.1:80',
            '[45.83.91.1]:80',
            '[2001:4860:4860::8888]:',
            '[example.com]:443',
            'example.com:443',
            '45.83.91.1:' . str_repeat('1', 1_000_000),
            '[' . str_repeat(':', 1_000_000) . ']',
        ] as $address) {
            $lookup = self::core(new MwOptions(client: self::client($stub)))->evaluate(new Req([], $address));

            $why = substr($address, 0, 40);
            self::assertSame($address, $lookup?->ip, $why);
            self::assertSame(ErrorKind::BadRequest, $lookup?->error?->kind, $why);
        }
        self::assertSame([], $stub->calls);

        // Only a proxy writes a port, so the client itself still refuses one.
        $this->expectException(VPNDetectionException::class);
        self::client($stub)->lookup('45.83.91.1:51234');
    }

    public function testAnUnresolvableAddressWarnsAndDoesNotBlock(): void
    {
        $warnings = [];
        $core = new Core(
            new MwOptions(
                apiKey: 'k',
                blockCondition: ['isVpn' => true],
                onWarn: function (string $m) use (&$warnings): void {
                    $warnings[] = $m;
                },
            ),
            fn (Req $r): ?string => null,
        );
        $lookup = $core->evaluate(new Req());
        self::assertFalse($lookup?->blocked);
        self::assertInstanceOf(VPNDetectionException::class, $lookup?->error);
        self::assertStringContainsString('could not resolve a client address', $warnings[0]);
    }

    private const GOOGLEBOT = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';

    /** @return array<string, mixed> An answer for the public peer carrying this verdict, or none. */
    private static function judged(?string $verdict, bool $isVpn = true): array
    {
        $body = ['ip' => self::PUBLIC_IP, 'is_vpn' => $isVpn];
        if ($verdict !== null) {
            $body['user_agent'] = ['agent' => 'Googlebot', 'kind' => 'bot', 'verdict' => $verdict];
        }
        return $body;
    }

    /** @return array<string, mixed> */
    private static function sentQuery(Stub $stub): array
    {
        parse_str($stub->requests[0]->getUri()->getQuery(), $query);
        return $query;
    }

    public function testAllowBotsSendsTheRequestsOwnUserAgent(): void
    {
        $stub = self::serving(self::judged('verified'));
        $request = new Req(['user-agent' => self::GOOGLEBOT]);
        $lookup = self::core(new MwOptions(client: self::client($stub), allowBots: true))
            ->evaluate($request, $request->headers['user-agent']);

        self::assertSame(['/' . self::PUBLIC_IP], $stub->calls, 'a public peer, looked up');
        self::assertSame(['user_agent' => self::GOOGLEBOT], self::sentQuery($stub));
        self::assertSame('verified', $lookup?->result?->userAgent?->verdict);
    }

    public function testAllowBotsOffSendsNoUserAgent(): void
    {
        $stub = self::serving(self::judged(null));
        self::core(new MwOptions(client: self::client($stub)))->evaluate(new Req(), self::GOOGLEBOT);

        self::assertSame(['/' . self::PUBLIC_IP], $stub->calls);
        self::assertSame([], self::sentQuery($stub));
    }

    public function testAnAbsentOrEmptyUserAgentSendsNoneAndWarnsNothing(): void
    {
        foreach ([null, ''] as $agent) {
            $warnings = [];
            $stub = self::serving(self::judged(null));
            self::core(new MwOptions(
                client: self::client($stub),
                allowBots: true,
                onWarn: function (string $m) use (&$warnings): void {
                    $warnings[] = $m;
                },
            ))->evaluate(new Req(), $agent);

            self::assertSame([], self::sentQuery($stub), var_export($agent, true));
            self::assertSame([], $warnings, var_export($agent, true));
        }
    }

    public function testAVerifiedCrawlerPassesAConditionItOtherwiseMeets(): void
    {
        foreach ([['verified', false], ['spoofed', true], ['not_bot', true], ['unverifiable', true], [null, true]] as [$verdict, $blocked]) {
            $stub = self::serving(self::judged($verdict));
            $lookup = self::core(new MwOptions(
                client: self::client($stub),
                blockCondition: ['isVpn' => true],
                allowBots: true,
                onMissingField: 'ignore',
            ))->evaluate(new Req(), self::GOOGLEBOT);

            $why = var_export($verdict, true);
            self::assertSame($blocked, $lookup?->blocked, $why);
            self::assertTrue($lookup->result?->isVpn, "{$why}: the answer is still attached");
        }
    }

    public function testWithAllowBotsOffAVerifiedAnswerIsStillRefused(): void
    {
        $stub = self::serving(self::judged('verified'));
        $lookup = self::core(new MwOptions(client: self::client($stub), blockCondition: ['isVpn' => true]))
            ->evaluate(new Req(), self::GOOGLEBOT);

        self::assertTrue($lookup?->blocked);
    }

    public function testAConditionNamingTheUserAgentWorksWithAllowBots(): void
    {
        foreach ([['spoofed', true], ['not_bot', false], ['verified', false]] as [$verdict, $blocked]) {
            $stub = self::serving(self::judged($verdict, isVpn: false));
            $lookup = self::core(new MwOptions(
                client: self::client($stub),
                blockCondition: ['userAgent' => ['verdict' => 'spoofed']],
                allowBots: true,
            ))->evaluate(new Req(), self::GOOGLEBOT);

            self::assertSame($blocked, $lookup?->blocked, $verdict);
        }
    }

    public function testAnAnswerWithoutAVerdictWarnsOnceOrThrows(): void
    {
        $warnings = [];
        $stub = self::serving(self::judged(null, isVpn: false));
        $core = self::core(new MwOptions(
            client: self::client($stub),
            allowBots: true,
            onWarn: function (string $m) use (&$warnings): void {
                $warnings[] = $m;
            },
        ));
        $core->evaluate(new Req(), self::GOOGLEBOT);
        $core->evaluate(new Req(), self::GOOGLEBOT);
        self::assertCount(1, $warnings);
        self::assertStringContainsString('user_agent', $warnings[0]);

        $quiet = [];
        self::core(new MwOptions(
            client: self::client($stub),
            allowBots: true,
            onMissingField: 'ignore',
            onWarn: function (string $m) use (&$quiet): void {
                $quiet[] = $m;
            },
        ))->evaluate(new Req(), self::GOOGLEBOT);
        self::assertSame([], $quiet);

        $this->expectException(\RuntimeException::class);
        self::core(new MwOptions(client: self::client($stub), allowBots: true, onMissingField: 'throw'))
            ->evaluate(new Req(), self::GOOGLEBOT);
    }

    private const PEER = '66.249.66.1';
    private const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36';

    private static function crawler(int $n): string
    {
        return "Mozilla/5.0 (compatible; Examplebot/{$n}.0)";
    }

    /** @return array<string, mixed> */
    private static function crawlerCorpus(): array
    {
        /** @var array<string, mixed> $data */
        $data = json_decode(
            (string) file_get_contents(__DIR__ . '/../testdata/testdata.json'),
            true,
            512,
            JSON_THROW_ON_ERROR
        );
        return $data['crawlerAgents'];
    }

    /**
     * A bot's address, answering `verified` to any agent that arrives, with `$extra` members
     * on every answer, and recording the agent each lookup carried (null for none).
     *
     * @param list<?string> $agents
     * @param array<string, mixed> $extra
     * @param string $verdict What an agent that arrives is judged
     * @param ?CacheInterface $store The client's PSR-16 store, when it keeps its answers in one
     */
    private static function botsAddress(
        array &$agents,
        array $extra = [],
        string $verdict = 'verified',
        ?CacheInterface $store = null,
    ): Client {
        $handler = function (RequestInterface $request) use (&$agents, $extra, $verdict) {
            parse_str($request->getUri()->getQuery(), $query);
            $agent = $query['user_agent'] ?? null;
            $agents[] = $agent;
            $body = ['ip' => ltrim($request->getUri()->getPath(), '/'), 'is_vpn' => false, 'is_bot' => true] + $extra;
            if ($agent !== null) {
                $body['user_agent'] = ['agent' => 'Googlebot', 'kind' => 'bot', 'verdict' => $verdict];
            }
            return Create::promiseFor(new Response(
                200,
                ['Content-Type' => 'application/json'],
                json_encode($body, JSON_THROW_ON_ERROR),
            ));
        };
        $http = new GuzzleClient(['handler' => HandlerStack::create($handler)]);
        return new Client($store === null
            ? new Options(cache: false, retries: 0, httpClient: $http)
            : new Options(retries: 0, cacheStore: $store, httpClient: $http));
    }

    public function testOnlyAnAgentNamingACrawlerIsSentAsTheCorpusSays(): void
    {
        $corpus = self::crawlerCorpus();
        self::assertNotEmpty($corpus['crawlers']);
        self::assertNotEmpty($corpus['others']);
        foreach ($corpus['crawlers'] as $agent) {
            self::assertTrue(Core::namesCrawler($agent), $agent);
        }
        foreach ($corpus['others'] as $agent) {
            self::assertFalse(Core::namesCrawler($agent), $agent);
        }
        foreach ($corpus['terms'] as $term) {
            self::assertTrue(Core::namesCrawler('x ' . strtoupper($term) . ' y'), $term);
        }

        $agents = [];
        $lookup = self::core(new MwOptions(
            client: self::botsAddress($agents),
            blockCondition: ['isBot' => true],
            allowBots: true,
            onMissingField: 'ignore',
        ))->evaluate(new Req(ip: self::PEER), self::CHROME);
        self::assertSame([null], $agents, 'a browser\'s agent stays off the lookup');
        self::assertTrue($lookup?->blocked);
    }

    public function testAnotherCrawlerOnTheSameAddressKeepsTheOriginalDeadline(): void
    {
        $agents = [];
        $core = self::core(new MwOptions(client: self::botsAddress($agents), allowBots: true));
        $peer = new Req(ip: self::PEER);
        $core->evaluate($peer, self::crawler(1));

        // Move the deadline halfway through the hour so a reset is visible without a sleep.
        $records = self::remembered($core, null);
        $address = array_key_first($records);
        $deadline = $records[$address][0] -= 1800;
        (new \ReflectionProperty(Core::class, 'agents'))->setValue($core, $records);
        $core->evaluate($peer, self::crawler(2));

        self::assertSame([self::crawler(1), self::crawler(2)], $agents);
        self::assertSame($deadline, self::remembered($core, null)[$address][0]);
    }

    public function testOneAddressIsLookedUpWithAtMostFourCrawlerAgentsAndNonePassesPastThem(): void
    {
        self::assertSame(4, Core::MAX_AGENTS_PER_ADDRESS);
        $agents = [];
        $core = self::core(new MwOptions(
            client: self::botsAddress($agents),
            blockCondition: ['isBot' => true],
            allowBots: true,
            onMissingField: 'ignore',
        ));
        $eval = fn (int $n, string $ip = self::PEER): ?Lookup => $core->evaluate(new Req(ip: $ip), self::crawler($n));

        for ($n = 1; $n <= 4; $n++) {
            self::assertFalse($eval($n)?->blocked, "agent {$n}");
        }
        $past = $eval(5);
        self::assertTrue($past?->blocked, 'an agent past the bound is never let through as verified');
        self::assertNull($past->result?->userAgent);
        self::assertFalse($eval(1)?->blocked, 'a known agent is still sent');
        self::assertSame(
            [self::crawler(1), self::crawler(2), self::crawler(3), self::crawler(4), null, self::crawler(1)],
            $agents,
        );

        self::assertFalse($eval(5, '66.249.66.2')?->blocked, 'each address has its own bound');
        self::assertSame(self::crawler(5), $agents[array_key_last($agents)]);
    }

    /**
     * Under PHP-FPM every request builds its own core, so the record of an address's agents lives in
     * the client's PSR-16 store: one key per address, digests rather than agents, the hour counted
     * from the first.
     */
    public function testAnAddressesCrawlerAgentsOutliveTheCoreInTheClientsStore(): void
    {
        $store = new ArrayStore();
        $agents = [];
        $fresh = static function () use (&$agents, $store): Core {
            return self::core(new MwOptions(
                client: self::botsAddress($agents, store: $store),
                blockCondition: ['isBot' => true],
                allowBots: true,
                onMissingField: 'ignore',
            ));
        };
        $eval = static fn (int $n, string $ip = self::PEER): ?Lookup => $fresh()->evaluate(new Req(ip: $ip), self::crawler($n));
        $keys = static fn (): array => array_values(array_filter(
            array_keys($store->values),
            static fn (string $k): bool => str_starts_with($k, 'vpndetection.agents.'),
        ));

        $until = 0;
        for ($n = 1; $n <= 4; $n++) {
            self::assertFalse($eval($n)?->blocked, "agent {$n}, from a core of its own");
            self::assertCount(1, $keys(), 'one key for the address');
            if ($n === 1) {
                self::assertEqualsWithDelta(time() + 3600, $store->values[$keys()[0]]['until'], 5, 'an hour from the first');
                // Half the hour has gone: the agents that follow must not start it over.
                $store->values[$keys()[0]]['until'] = $until = time() + 1800;
            }
        }
        self::assertSame($until, $store->values[$keys()[0]]['until'], 'an agent added leaves the hour as it was');
        $record = $store->values[$keys()[0]];
        self::assertCount(4, $record['agents']);
        foreach ($record['agents'] as $n => $digest) {
            self::assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $digest);
            self::assertStringNotContainsString(self::crawler($n + 1), json_encode($record, JSON_THROW_ON_ERROR));
        }

        $past = $eval(5);
        self::assertTrue($past?->blocked, 'a fifth agent, from a core that never saw the others, is past the bound');
        self::assertNull($past->result?->userAgent);
        self::assertNull($agents[array_key_last($agents)], 'and none was sent');
        self::assertFalse($eval(1)?->blocked, 'a known agent is sent again');
        self::assertSame($record, $store->values[$keys()[0]], 'neither touched the record');

        self::assertFalse($eval(5, '66.249.66.2')?->blocked, 'each address has its own record');
        self::assertCount(2, $keys());
        self::assertSame(self::crawler(5), $agents[array_key_last($agents)]);

        $store->values[$keys()[0]]['until'] = time() - 1;
        self::assertFalse($eval(5)?->blocked, 'a lapsed record remembers nothing');
        self::assertSame(self::crawler(5), $agents[array_key_last($agents)]);
        self::assertCount(1, $store->values[$keys()[0]]['agents']);
    }

    public function testAStoreThatFailsLeavesTheBoundToTheCore(): void
    {
        $store = new ArrayStore();
        $store->failing = true;
        $agents = [];
        $core = self::core(new MwOptions(
            client: self::botsAddress($agents, store: $store),
            blockCondition: ['isBot' => true],
            allowBots: true,
            onMissingField: 'ignore',
        ));
        for ($n = 1; $n <= 4; $n++) {
            self::assertFalse($core->evaluate(new Req(ip: self::PEER), self::crawler($n))?->blocked, "agent {$n}");
        }
        self::assertTrue($core->evaluate(new Req(ip: self::PEER), self::crawler(5))?->blocked, 'past the bound');
        self::assertNull($agents[array_key_last($agents)]);
    }

    /** @return array<string, array{0: bool}> */
    public static function recordHomes(): array
    {
        return ['in memory' => [false], 'in the client\'s store' => [true]];
    }

    /**
     * Only a public address is judged, so only one is remembered: a bogon is answered here, and a
     * zoned address or other text is refused, as it was. A visitor writing a new one a request into
     * a header the selector trusts would otherwise make a new record, and get four more agents, each
     * time.
     */
    #[DataProvider('recordHomes')]
    public function testNoAgentIsRememberedForAnythingButAPublicAddress(bool $stored): void
    {
        $bogons = ['10.0.0.1', '127.0.0.1', '::1', 'fd00::7', 'fe80::1%eth0'];
        // A zoned public IPv6 address is sent, and the API refuses it. The rest is no address.
        $zoned = ['2606:4700:4700::1111%eth0', '2606:4700:4700::1111%' . str_repeat('z', 8000)];
        $refused = [...$zoned, self::PEER . '%eth0', 'not an address', str_repeat('a', 8192)];
        for ($n = 0; $n < 20; $n++) {
            $refused[] = str_pad("visitor {$n} ", 8192, 'x');
        }
        foreach ([false, true] as $failClosed) {
            $store = $stored ? new ArrayStore() : null;
            $stub = new Stub();
            $core = self::core(new MwOptions(
                client: new Client($store === null
                    ? new Options(cache: false, retries: 0, httpClient: $stub->client)
                    : new Options(retries: 0, cacheStore: $store, httpClient: $stub->client)),
                ipSelector: self::selectors()->header('X-Client-IP'),
                blockCondition: ['isBot' => true],
                allowBots: true,
                failClosed: $failClosed,
                onWarn: static function (string $m): void {
                },
            ));

            foreach ($bogons as $ip) {
                $lookup = $core->evaluate(new Req(['x-client-ip' => $ip]), self::crawler(1));
                self::assertTrue($lookup?->result?->isBogon, $ip);
                self::assertFalse($lookup->blocked, $ip);
            }
            foreach ($refused as $ip) {
                $why = substr($ip, 0, 40);
                $lookup = $core->evaluate(new Req(['x-client-ip' => $ip]), self::crawler(1));
                self::assertSame(ErrorKind::BadRequest, $lookup?->error?->kind, $why);
                self::assertSame($failClosed, $lookup->blocked, $why);
            }

            self::assertSame([], self::remembered($core, $store));
            self::assertCount(count($zoned), $stub->requests);
            foreach ($stub->requests as $request) {
                self::assertSame('', $request->getUri()->getQuery(), 'no agent was sent');
            }
        }
    }

    /** Zones and other spellings of one public address neither add a record nor start its bound over. */
    #[DataProvider('recordHomes')]
    public function testOnePublicAddressKeepsOneRecordHoweverItIsWritten(bool $stored): void
    {
        $store = $stored ? new ArrayStore() : null;
        $agents = [];
        $core = self::core(new MwOptions(
            client: self::botsAddress($agents, store: $store),
            ipSelector: self::selectors()->header('X-Client-IP'),
            blockCondition: ['isBot' => true],
            allowBots: true,
            onMissingField: 'ignore',
        ));
        $eval = fn (string $ip, int $n): ?Lookup => $core->evaluate(new Req(['x-client-ip' => $ip]), self::crawler($n));

        for ($n = 1; $n <= 4; $n++) {
            $eval('2606:4700:4700::1111', $n);
        }
        self::assertSame(array_map(self::crawler(...), [1, 2, 3, 4]), $agents, 'a public address has its four');
        $record = self::remembered($core, $store);
        self::assertCount(1, $record);

        foreach (['2606:4700:4700::1111%1', '2606:4700:4700::1111%2'] as $zoned) {
            $eval($zoned, 5);
            self::assertNull($agents[array_key_last($agents)], $zoned);
        }
        self::assertTrue($eval('2606:4700:4700:0:0:0:0:1111', 5)?->blocked, 'another spelling is past the bound too');
        self::assertNull($agents[array_key_last($agents)]);
        self::assertSame($record, self::remembered($core, $store));

        $eval('::ffff:' . self::PEER, 1);
        $eval(self::PEER, 2);
        self::assertCount(2, self::remembered($core, $store), 'a mapped address is the IPv4 address it carries');
    }

    /** @return array<string, mixed> The crawler-agent records, wherever this core keeps them. */
    private static function remembered(Core $core, ?ArrayStore $store): array
    {
        if ($store === null) {
            return (new \ReflectionProperty(Core::class, 'agents'))->getValue($core);
        }
        return array_filter(
            $store->values,
            static fn (string $key): bool => str_starts_with($key, 'vpndetection.agents.'),
            ARRAY_FILTER_USE_KEY,
        );
    }

    // An answer to a lookup sent without the agent has no `userAgent`, just as on a plan that does
    // not include the verdict, so the lookup has to say which it was.
    #[DataProvider('recordHomes')]
    public function testAnAgentPastTheBoundIsSaidToBeWithheld(bool $stored): void
    {
        $store = $stored ? new ArrayStore() : null;
        $agents = [];
        $core = self::core(new MwOptions(client: self::botsAddress($agents, store: $store), allowBots: true));
        $said = [];
        for ($n = 1; $n <= 5; $n++) {
            $said[] = $core->evaluate(new Req(ip: self::PEER), self::crawler($n))?->agentWithheld;
        }

        self::assertSame([false, false, false, false, true], $said);
        self::assertNull($agents[array_key_last($agents)]);
        self::assertFalse($core->evaluate(new Req(ip: self::PEER), self::crawler(1))?->agentWithheld, 'a known agent is sent');
    }

    public function testANameCutOffTheAgentIsSaidToBeWithheld(): void
    {
        $agents = [];
        $core = self::core(new MwOptions(
            client: self::botsAddress($agents),
            blockCondition: ['isBot' => true],
            allowBots: true,
            onMissingField: 'ignore',
        ));

        $cut = $core->evaluate(new Req(ip: self::PEER), str_repeat('a', 1100) . ' Googlebot/2.1');
        self::assertTrue($cut?->agentWithheld);
        self::assertTrue($cut->blocked, 'no verdict came back, so nothing lets it through');
        self::assertSame([null], $agents);

        $kept = $core->evaluate(new Req(ip: self::PEER), 'Googlebot/2.1 ' . str_repeat('a', 1100));
        self::assertFalse($kept?->agentWithheld, 'cut, but its name is sent');
        self::assertSame(1024, strlen((string) $agents[1]));
    }

    public function testAFailedLookupStillSaysItsAgentWasWithheld(): void
    {
        $stub = new Stub(Stub::lookups([self::PUBLIC_IP => ['status' => 500, 'body' => ['rc' => 'ERROR']]]));
        $core = self::core(new MwOptions(
            client: self::client($stub),
            allowBots: true,
            onWarn: static function (string $m): void {
            },
        ));

        $lookup = $core->evaluate(new Req(), str_repeat('a', 1100) . ' Googlebot/2.1');

        self::assertNotNull($lookup?->error);
        self::assertTrue($lookup->agentWithheld);
    }

    public function testNothingIsSaidToBeWithheldWhereThereWasNothingToSend(): void
    {
        $agents = [];
        $on = self::core(new MwOptions(client: self::botsAddress($agents), allowBots: true));
        $off = self::core(new MwOptions(client: self::botsAddress($agents)));
        $cut = str_repeat('a', 1100) . ' Googlebot/2.1';

        foreach ([
            'a browser' => [$on, self::PEER, self::CHROME],
            'a long browser agent' => [$on, self::PEER, self::CHROME . str_repeat('a', 1100)],
            'no agent' => [$on, self::PEER, null],
            'a private address' => [$on, '10.0.0.1', $cut],
            'a private address, a short agent' => [$on, '10.0.0.1', self::crawler(1)],
            'allowBots off' => [$off, self::PEER, $cut],
            'allowBots off, a short agent' => [$off, self::PEER, self::crawler(1)],
        ] as $why => [$core, $ip, $agent]) {
            self::assertFalse($core->evaluate(new Req(ip: $ip), $agent)?->agentWithheld, $why);
        }
    }

    public function testPastTheBoundAnAddressItsOperatorVouchesForStillPasses(): void
    {
        $agents = [];
        $core = self::core(new MwOptions(
            client: self::botsAddress($agents, ['bot' => ['verified' => true]]),
            blockCondition: ['isBot' => true],
            allowBots: true,
            onMissingField: 'ignore',
        ));
        for ($n = 1; $n <= 5; $n++) {
            self::assertFalse($core->evaluate(new Req(ip: self::PEER), self::crawler($n))?->blocked, "agent {$n}");
        }
        self::assertNull($agents[array_key_last($agents)]);
        self::assertTrue(
            $core->evaluate(new Req(ip: self::PEER), self::CHROME)?->blocked,
            'a browser on that address is judged as the condition says',
        );
    }

    public function testAConditionOnTheVerdictIsNoPlanGapForARequestThatSentNoAgent(): void
    {
        $forged = ['userAgent' => ['verdict' => 'spoofed']];
        foreach ([self::CHROME, null] as $header) {
            $warnings = [];
            $agents = [];
            $lookup = self::core(new MwOptions(
                client: self::botsAddress($agents, verdict: 'spoofed'),
                blockCondition: $forged,
                allowBots: true,
                onMissingField: 'throw',
                onWarn: function (string $m) use (&$warnings): void {
                    $warnings[] = $m;
                },
            ))->evaluate(new Req(ip: self::PEER), $header);
            self::assertFalse($lookup?->blocked, var_export($header, true));
            self::assertSame([null], $agents);
            self::assertSame([], $warnings);
        }

        $agents = [];
        $core = self::core(new MwOptions(
            client: self::botsAddress($agents, verdict: 'spoofed'),
            blockCondition: $forged,
            allowBots: true,
            onMissingField: 'throw',
        ));
        for ($n = 1; $n <= 4; $n++) {
            $core->evaluate(new Req(ip: self::PEER), self::crawler($n));
        }
        self::assertFalse(
            $core->evaluate(new Req(ip: self::PEER), self::crawler(5))?->blocked,
            'past the bound, no gap either',
        );

        $warned = [];
        $stub = [];
        self::core(new MwOptions(
            client: self::botsAddress($stub, verdict: 'spoofed'),
            blockCondition: $forged,
            onWarn: function (string $m) use (&$warned): void {
                $warned[] = $m;
            },
        ))->evaluate(new Req(ip: self::PEER));
        self::assertCount(1, $warned, 'off, a condition on the verdict can never match, and says so');
    }

    public function testABogonPeerIsAnsweredLocallyAndLetsNothingThrough(): void
    {
        $warnings = [];
        $stub = self::serving(self::judged('verified'));
        $lookup = self::core(new MwOptions(
            client: self::client($stub),
            ipSelector: fn (Req $r): string => '10.0.0.1',
            blockCondition: ['isBogon' => true],
            allowBots: true,
            onWarn: function (string $m) use (&$warnings): void {
                $warnings[] = $m;
            },
        ))->evaluate(new Req(), self::GOOGLEBOT);

        self::assertSame([], $stub->calls);
        self::assertTrue($lookup?->blocked);
        self::assertCount(1, $warnings, 'the private-address warning alone');
    }

    /**
     * A bogon peer, local development behind no proxy, is answered locally in the widest
     * shape and carries no verdict, and that is no plan gap: onMissingField set to throw
     * answered a crawler's request there with an error.
     */
    public function testABogonPeerWithACrawlerAgentIsNoPlanGap(): void
    {
        $forged = ['userAgent' => ['verdict' => 'spoofed']];
        foreach (['127.0.0.1', '10.0.0.1', '::1'] as $peer) {
            foreach (['throw', 'warn'] as $action) {
                $why = "{$peer}, {$action}";
                $agents = [];
                $warnings = [];
                $core = self::core(new MwOptions(
                    client: self::botsAddress($agents, verdict: 'spoofed'),
                    blockCondition: $forged,
                    allowBots: true,
                    onMissingField: $action,
                    onWarn: function (string $m) use (&$warnings): void {
                        $warnings[] = $m;
                    },
                ));
                try {
                    $lookup = $core->evaluate(new Req(ip: $peer), self::GOOGLEBOT);
                } catch (\RuntimeException $error) {
                    self::fail("{$why}: reported a plan gap for a bogon: {$error->getMessage()}");
                }
                self::assertFalse($lookup?->blocked, $why);
                self::assertTrue($lookup->result?->isBogon, "{$why}: the bogon's own answer");
                self::assertSame([], $agents, "{$why}: a bogon reached the origin");
                self::assertSame([], Condition::missingMembers($forged, $lookup->result), $why);
                foreach ($warnings as $warning) {
                    self::assertStringNotContainsString('does not include', $warning, $why);
                }
            }
        }
    }

    /** The words for a lookup that failed, as this core says them. */
    private static function failureLine(string $kind, bool $failClosed): string
    {
        $outcome = $failClosed ? 'refused' : 'let through';
        return match ($kind) {
            'unauthorized', 'forbidden' => "a lookup raised {$kind}: the API refused this API key, so requests "
                . "are not being checked. This one was {$outcome}, with nothing attached. Set a key that works "
                . '(logged at most once a minute).',
            // The corpus's one `bad_request` that is said: a 404.
            'bad_request' => "a lookup raised {$kind}: the base URL answered 404, which the API never does for "
                . "an address, so requests are not being checked. This one was {$outcome}, with nothing attached. "
                . 'Check the base URL (logged at most once a minute).',
            default => "a lookup raised {$kind}, so this request was {$outcome} without being checked "
                . '(logged at most once a minute).',
        };
    }

    /**
     * @param array<string, mixed> $case A `status`, and the `headers` and `body` it is served with.
     * @param list<string> $errors
     * @param list<string> $warnings
     */
    private static function failing(array $case, bool $failClosed, array &$errors, array &$warnings, ?ArrayStore $store = null): Core
    {
        $stub = new Stub(Stub::lookups([self::PUBLIC_IP => [
            'status' => $case['status'], 'headers' => $case['headers'], 'body' => $case['body'],
        ]]));
        return self::core(new MwOptions(
            client: new Client(new Options(cache: $store !== null, retries: 0, cacheStore: $store, httpClient: $stub->client)),
            blockCondition: ['isVpn' => true],
            failClosed: $failClosed,
            onWarn: static function (string $m) use (&$warnings): void {
                $warnings[] = $m;
            },
            onError: static function (string $m) use (&$errors): void {
                $errors[] = $m;
            },
        ));
    }

    public function testAFailedLookupIsSaidAtItsLevelOnceAMinute(): void
    {
        $failed = self::corpus()['failedLookups'];
        self::assertNotEmpty($failed['cases']);
        foreach ($failed['cases'] as $case) {
            foreach ([false, true] as $failClosed) {
                $why = "{$case['name']}, " . ($failClosed ? 'failClosed' : 'fail open');
                $errors = $warnings = [];
                $core = self::failing($case, $failClosed, $errors, $warnings);
                $now = 1000.0;
                (new \ReflectionProperty(Core::class, 'clock'))->setValue($core, static function () use (&$now): float {
                    return $now;
                });
                $want = $case['log'] === null ? [] : [self::failureLine($case['log']['names'], $failClosed)];
                $wanted = ($case['log']['level'] ?? '') === 'error' ? [$want, []] : [[], $want];

                for ($i = 0; $i < 5; $i++) {
                    $lookup = $core->evaluate(new Req());
                    self::assertSame(
                        !$failed['expect'][$failClosed ? 'failClosed' : 'failOpen']['passes'],
                        $lookup?->blocked,
                        $why,
                    );
                    self::assertNotNull($lookup->error, $why);
                    self::assertNull($lookup->result, $why);
                    $now += 11;
                }
                self::assertSame($wanted, [$errors, $warnings], "{$why}: five requests, one line");

                // A minute on, the next failure says so again.
                $now = 1060.0;
                $core->evaluate(new Req());
                self::assertCount(2 * count($want), [...$errors, ...$warnings], "{$why}: a minute on");
            }
        }
    }

    // Each line has a clock of its own, so a refused key does not hide an outage or a spent quota.
    public function testARefusedKeyAPassingFailureAndASpentQuotaEachHaveAClock(): void
    {
        $quota = self::corpus()['quotaSpent'];
        $stub = new Stub(Stub::lookups([self::PUBLIC_IP => [
            ['status' => 401, 'body' => ['error' => 'unknown API key']],
            ['status' => 503, 'body' => ['rc' => 'UNAVAILABLE']],
            ['status' => $quota['status'], 'headers' => $quota['headers'], 'body' => $quota['body']],
        ]]));
        $errors = $warnings = [];
        $core = self::core(new MwOptions(
            client: self::client($stub),
            onWarn: static function (string $m) use (&$warnings): void {
                $warnings[] = $m;
            },
            onError: static function (string $m) use (&$errors): void {
                $errors[] = $m;
            },
        ));
        foreach ([1, 2, 3] as $_) {
            $core->evaluate(new Req());
        }
        self::assertCount(2, $errors);
        self::assertStringContainsString('unauthorized', $errors[0]);
        self::assertStringContainsString('quota_exceeded', $errors[1]);
        self::assertSame([self::failureLine('server_error', false)], $warnings);
    }

    public function testA404IsSaidWithoutTheBaseUrlAndOnTheRefusedKeysClockAndNoOtherBadRequestIs(): void
    {
        $errors = $warnings = [];
        $stub = new Stub(Stub::lookups([self::PUBLIC_IP => [
            ['status' => 400, 'body' => ['error' => 'no']],
            ['status' => 405, 'body' => ['error' => 'no']],
            ['status' => 414, 'body' => ['error' => 'no']],
            ['status' => 404, 'body' => ['error' => 'served-text']],
            ['status' => 401, 'body' => ['error' => 'unknown API key']],
        ]]));
        $core = self::core(new MwOptions(
            client: new Client(new Options(
                baseUrl: 'https://someone:hunter2@gateway.example.test',
                cache: false,
                retries: 0,
                httpClient: $stub->client,
            )),
            onWarn: static function (string $m) use (&$warnings): void {
                $warnings[] = $m;
            },
            onError: static function (string $m) use (&$errors): void {
                $errors[] = $m;
            },
        ));

        foreach ([400, 405, 414] as $status) {
            self::assertSame($status, $core->evaluate(new Req())?->error?->status);
        }
        self::assertSame([], [...$errors, ...$warnings]);
        // The refused key that follows is inside the same minute, so it adds no line.
        $core->evaluate(new Req());
        $core->evaluate(new Req());

        self::assertCount(1, $errors);
        self::assertStringContainsString('404', $errors[0]);
        self::assertSame([], $warnings);
        foreach (['hunter2', 'gateway.example.test', 'served-text', self::PUBLIC_IP] as $text) {
            self::assertStringNotContainsString($text, $errors[0]);
        }
    }

    public function testA404ForAZonedAddressIsNotSaidSinceAVisitorWritesTheZone(): void
    {
        $said = [];
        $zoned = '2606:4700:4700::1111%x/../y';
        $stub = new Stub(Stub::lookups([$zoned => ['status' => 404, 'body' => ['error' => 'no']]]));
        $core = self::core(new MwOptions(
            client: self::client($stub),
            onError: static function (string $m) use (&$said): void {
                $said[] = $m;
            },
        ));

        self::assertSame(404, $core->evaluate(new Req(ip: $zoned))?->error?->status);
        self::assertSame([], $said);
    }

    public function testAnUnreachableApiIsAWarningOnceAMinute(): void
    {
        $warnings = [];
        $core = self::core(new MwOptions(
            client: self::client(new Stub(Stub::lookups([self::PUBLIC_IP => Stub::transportFailure()]))),
            onWarn: static function (string $m) use (&$warnings): void {
                $warnings[] = $m;
            },
        ));
        foreach ([1, 2, 3] as $_) {
            $core->evaluate(new Req());
        }
        self::assertSame([self::failureLine('network', false)], $warnings);
    }

    public function testAFailedLookupIsSaidOncePerMinuteAcrossInstancesSharingAStore(): void
    {
        $cases = array_column(self::corpus()['failedLookups']['cases'], null, 'name');
        foreach (['unknown-key' => 'errors', 'server-fault' => 'warnings'] as $name => $sink) {
            $store = new ArrayStore();
            $errors = $warnings = [];
            foreach ([1, 2, 3] as $_) {
                // PHP-FPM builds the core afresh for every request.
                self::failing($cases[$name], false, $errors, $warnings, $store)->evaluate(new Req());
            }
            self::assertCount(1, $sink === 'errors' ? $errors : $warnings, $name);
        }
    }

    public function testAFailedLookupGoesToTheErrorLogWithoutASink(): void
    {
        $log = (string) tempnam(sys_get_temp_dir(), 'log');
        $was = ini_set('error_log', $log);
        try {
            foreach ([401, 503] as $status) {
                self::core(new MwOptions(client: self::client(new Stub(Stub::lookups([
                    self::PUBLIC_IP => ['status' => $status, 'body' => ['error' => 'no']],
                ])))))->evaluate(new Req());
            }
            $written = (string) file_get_contents($log);
        } finally {
            ini_set('error_log', (string) $was);
            unlink($log);
        }
        self::assertStringContainsString('[vpndetection] error: ' . self::failureLine('unauthorized', false), $written);
        self::assertStringContainsString('[vpndetection] ' . self::failureLine('server_error', false), $written);
    }

    public function testAMiddlewareWithNoKeyWarnsOnceWhenItIsBuilt(): void
    {
        $noKey = self::corpus()['noKey'];
        $warnings = [];
        $onWarn = static function (string $m) use (&$warnings): void {
            $warnings[] = $m;
        };
        foreach ($noKey['keys'] as $key) {
            $warnings = [];
            self::core(new MwOptions(apiKey: $key, onWarn: $onWarn));
            self::assertCount($noKey['warnings'], $warnings, var_export($key, true));
            self::assertStringContainsString($noKey['names'], $warnings[0]);
            self::assertStringContainsString('apiKey', $warnings[0]);
            self::assertStringContainsString('https://app.vpndetection.io', $warnings[0]);
            self::assertStringContainsString('may never match', $warnings[0]);
        }

        // A key, or a client of the caller's, is nothing to warn of.
        $warnings = [];
        self::core(new MwOptions(apiKey: 'k', onWarn: $onWarn));
        self::core(new MwOptions(client: new Client(new Options()), onWarn: $onWarn));
        self::assertSame([], $warnings);

        // Under PHP-FPM every request builds a core, and the client's store holds the once.
        $store = new ArrayStore();
        foreach ([1, 2, 3] as $_) {
            self::core(new MwOptions(cacheStore: $store, onWarn: $onWarn));
        }
        self::assertCount(1, $warnings);
    }

    public function testAnOptionTheCoreCallsThatCannotBeCalledIsRefusedWhenBuilt(): void
    {
        foreach (['skip', 'ipSelector', 'onWarn', 'onError'] as $name) {
            foreach (['App\\Missing::method', ['App\\Missing', 'method'], 'not a function'] as $given) {
                try {
                    self::core(new MwOptions(...['client' => new Client(new Options()), $name => $given]));
                    self::fail("the core took a {$name} it cannot call");
                } catch (\InvalidArgumentException $e) {
                    self::assertStringContainsString("{$name} must be callable", $e->getMessage());
                }
            }
        }
    }

    public function testALongAgentIsCutSoARefusedVisitorStaysRefused(): void
    {
        $case = self::corpus()['longAgent'];
        foreach ($case['agents'] as $agent) {
            $long = $agent['prefix'] . str_repeat($agent['repeat'], $agent['times']);
            $stub = self::serving(['ip' => self::PUBLIC_IP, 'is_vpn' => true]);
            $lookup = self::core(new MwOptions(
                client: self::client($stub),
                blockCondition: self::toIdiom($case['condition']),
                allowBots: true,
                onMissingField: 'ignore',
            ))->evaluate(new Req(), $long);

            self::assertSame($case['expect']['blocked'], $lookup?->blocked, $agent['repeat']);
            self::assertCount($case['expect']['requests'], $stub->requests);
            self::assertSame(substr($long, 0, $agent['sentBytes']), self::sentQuery($stub)['user_agent'] ?? null);
        }
    }

    public function testACoreBuiltFromAKeySendsItAndGivesUpAtItsOwnBound(): void
    {
        $origin = new Origin(['stallSeconds' => 6]);
        $core = self::core(new MwOptions(apiKey: 'k', baseUrl: $origin->baseUrl, onWarn: static function (): void {
        }));
        $started = microtime(true);
        try {
            $lookup = $core->evaluate(new Req());
        } finally {
            $elapsed = microtime(true) - $started;
            $origin->stop();
        }

        self::assertFalse($lookup?->blocked);
        self::assertSame(ErrorKind::Network, $lookup?->error?->kind);
        $sent = $origin->requests();
        self::assertCount(1, $sent, 'a request path retries nothing by default');
        self::assertSame('/' . self::PUBLIC_IP, $sent[0]['path']);
        self::assertSame('Bearer k', $sent[0]['headers']['authorization'] ?? null);
        self::assertGreaterThanOrEqual(2.2, $elapsed, 'gave up before its 2.5 s bound');
        self::assertLessThan(4.0, $elapsed, 'held the request past its 2.5 s bound');
    }
}

/** The least a framework can offer, so the core is exercised without one. */
final class Req
{
    /** @param array<string, string> $headers */
    public function __construct(
        public readonly array $headers = [],
        public readonly string $ip = '45.83.91.1',
    ) {
    }
}
