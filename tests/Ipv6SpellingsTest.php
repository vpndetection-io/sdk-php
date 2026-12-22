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
use VPNDetection\Middleware\Core;
use VPNDetection\Middleware\Options as MwOptions;
use VPNDetection\Middleware\RequestView;
use VPNDetection\Middleware\Selectors;
use VPNDetection\Options;
use VPNDetection\Result;
use VPNDetection\VPNDetectionException;

/**
 * One IPv6 address has many spellings, and the API answers `ip` in one of them whichever it was
 * asked about. A client that keyed its cache on the text it was handed asked for each spelling
 * again, and the middleware's bound of four crawler agents an address let four through for each.
 */
final class Ipv6SpellingsTest extends TestCase
{
    private const GOOGLEBOT = 'Googlebot/2.1 (+http://www.google.com/bot.html)';

    /** @return array<string, array{0: string, 1: list<string>}> */
    public static function spellingGroups(): array
    {
        $data = json_decode(
            (string) file_get_contents(__DIR__ . '/../testdata/testdata.json'),
            true,
            512,
            JSON_THROW_ON_ERROR,
        );
        self::assertNotEmpty($data['ipv6Spellings']);
        $groups = [];
        foreach ($data['ipv6Spellings'] as $group) {
            $groups[$group['carries']] = [$group['carries'], $group['ips']];
        }
        return $groups;
    }

    /**
     * Every spelling answered as the API answers it, `ip` in the canonical text, so a client that
     * asks again shows as a second request rather than as a 400.
     *
     * @param list<string> $spellings
     */
    private static function api(string $carries, array $spellings): Stub
    {
        $answer = Stub::ok(['ip' => $carries, 'is_vpn' => true]);
        return new Stub(Stub::lookups(array_fill_keys([$carries, ...$spellings], $answer)));
    }

    /** @param list<string> $ips */
    #[DataProvider('spellingGroups')]
    public function testEverySpellingLookedUpOnOneClientIsOneRequestForTheCarriedText(string $carries, array $ips): void
    {
        $stub = self::api($carries, $ips);
        $client = new Client(new Options(httpClient: $stub->client));
        foreach ($ips as $ip) {
            self::assertSame($carries, $client->lookup($ip)->ip, $ip);
        }
        self::assertSame(['/' . $carries], $stub->calls);
    }

    /** @param list<string> $ips */
    #[DataProvider('spellingGroups')]
    public function testEverySpellingIsOneEntryInAStoreAClientPerRequestSharesAndOneKeyOfItsAgent(
        string $carries,
        array $ips,
    ): void {
        $stub = self::api($carries, $ips);
        $store = new ArrayStore();
        foreach ($ips as $ip) {
            $client = new Client(new Options(httpClient: $stub->client, cacheStore: $store));
            self::assertSame($carries, $client->lookup($ip)->ip, $ip);
            self::assertSame($carries, $client->lookup($ip, ['userAgent' => self::GOOGLEBOT])->ip, $ip);
        }
        self::assertSame(['/' . $carries, '/' . $carries], $stub->calls, 'the plain answer and the agent\'s');
        self::assertCount(2, $store->values);
    }

    /** @param list<string> $ips */
    #[DataProvider('spellingGroups')]
    public function testABatchOfSpellingsSendsTheAddressOnceAndKeysAnAnswerUnderEachAsPassed(
        string $carries,
        array $ips,
    ): void {
        $stub = self::api($carries, $ips);
        $client = new Client(new Options(httpClient: $stub->client, cache: false));
        $got = $client->lookupBatch($ips);

        self::assertSame($ips, array_map(strval(...), array_keys($got)));
        foreach ($ips as $ip) {
            self::assertInstanceOf(Result::class, $got[$ip], $ip);
            self::assertSame($carries, $got[$ip]->ip, $ip);
        }
        self::assertSame([['ips' => [$carries]]], self::bodies($stub));
    }

    /** @param list<string> $ips */
    #[DataProvider('spellingGroups')]
    public function testABatchKeysAnAgentByTheTextItSendsTheAddressAs(string $carries, array $ips): void
    {
        $stub = self::api($carries, $ips);
        $client = new Client(new Options(httpClient: $stub->client, cache: false));
        $last = $ips[array_key_last($ips)];
        $got = $client->lookupBatch($ips, ['userAgents' => [$last => self::GOOGLEBOT]]);

        self::assertSame($ips, array_map(strval(...), array_keys($got)));
        // The address asked plainly and asked with the agent are two questions, so two requests.
        self::assertSame(
            [['ips' => [$carries]], ['ips' => [$carries], 'user_agents' => [$carries => self::GOOGLEBOT]]],
            self::bodies($stub),
        );
    }

    /** @param list<string> $ips */
    #[DataProvider('spellingGroups')]
    public function testABatchIsServedFromWhatAnotherSpellingLeftInTheCache(string $carries, array $ips): void
    {
        $stub = self::api($carries, $ips);
        $client = new Client(new Options(httpClient: $stub->client));
        $client->lookup($ips[0]);
        $got = $client->lookupBatch(array_slice($ips, 1));

        self::assertSame(array_slice($ips, 1), array_map(strval(...), array_keys($got)));
        self::assertSame(['/' . $carries], $stub->calls);
    }

    /** @return array<string, array{0: string, 1: string}> */
    public static function spellings(): array
    {
        return [
            'a single zero group is not compressed' => ['2606:4700:0:1:1:1:1:1', '2606:4700:0:1:1:1:1:1'],
            'the longest run is' => ['2606:4700:0:0:1:0:0:0', '2606:4700:0:0:1::'],
            'the first of two equal runs is' => ['2606:4700:0:0:1:0:0:1', '2606:4700::1:0:0:1'],
            'a run at the end' => ['2606:4700:0:0:0:0:0:0', '2606:4700::'],
            'uppercase hex' => ['2A00:1450:0:0:0:0:0:1', '2a00:1450::1'],
        ];
    }

    #[DataProvider('spellings')]
    public function testAnAddressIsSentAsRfc5952WritesIt(string $given, string $sent): void
    {
        $stub = self::api($sent, [$given]);
        (new Client(new Options(httpClient: $stub->client)))->lookup($given);
        self::assertSame(['/' . $sent], $stub->calls);
    }

    public function testABogonAnswerCarriesTheTextItWasAskedAboutAndNothingIsSent(): void
    {
        $stub = new Stub();
        $client = new Client(new Options(httpClient: $stub->client));
        foreach (['FD00:0:0:0:0:0:0:1', 'fd00::1', 'fe80:0000:0000:0000:0000:0000:0000:0001'] as $ip) {
            $result = $client->lookup($ip);
            self::assertTrue($result->isBogon, $ip);
            self::assertSame($ip, $result->ip);
        }
        $batch = $client->lookupBatch(['FD00:0:0:0:0:0:0:1', 'fd00::1']);
        self::assertSame('FD00:0:0:0:0:0:0:1', $batch['FD00:0:0:0:0:0:0:1']->ip);
        self::assertSame('fd00::1', $batch['fd00::1']->ip);
        self::assertSame([], $stub->calls);
    }

    public function testAZonedBogonIsAnsweredLocallyUnderItsOwnTextAndAZonedPublicAddressIsSentAsWritten(): void
    {
        $stub = new Stub();
        $client = new Client(new Options(httpClient: $stub->client, retries: 0));
        $zoned = ['fe80::1%eth0', '::1%lo', 'FE80:0:0:0:0:0:0:1%12', '::ffff:10.0.0.1%eth0'];
        foreach ($zoned as $ip) {
            $result = $client->lookup($ip);
            self::assertTrue($result->isBogon, $ip);
            self::assertSame($ip, $result->ip);
        }
        $batch = $client->lookupBatch($zoned);
        self::assertSame($zoned, array_keys($batch));
        foreach ($zoned as $ip) {
            self::assertInstanceOf(Result::class, $batch[$ip], $ip);
            self::assertTrue($batch[$ip]->isBogon, $ip);
            self::assertSame($ip, $batch[$ip]->ip);
        }
        self::assertSame([], $stub->calls);

        $client->lookupBatch(['2606:4700:4700::1111%eth0']);
        self::assertSame([['ips' => ['2606:4700:4700::1111%eth0']]], self::bodies($stub));
    }

    public function testAnIpv4AddressAndAStringThatIsNoAddressAreSentAsGiven(): void
    {
        $stub = new Stub(Stub::lookups(['8.8.8.8' => Stub::ok(['ip' => '8.8.8.8', 'is_vpn' => false])]));
        $client = new Client(new Options(httpClient: $stub->client, retries: 0));
        $client->lookup('8.8.8.8');
        try {
            $client->lookup('2606:4700:4700::GGGG');
            self::fail('a string that is no address is refused');
        } catch (VPNDetectionException $e) {
            self::assertSame(ErrorKind::BadRequest, $e->kind);
        }
        self::assertSame(['/8.8.8.8', '/2606:4700:4700::GGGG'], $stub->calls);
    }

    /**
     * A header selector can hand the middleware any spelling, and a socket peer is always the
     * canonical one: the five agents each spelling sends share the address's four places.
     *
     * @param list<string> $ips
     */
    #[DataProvider('spellingGroups')]
    public function testTheSpellingsOfOneAddressShareOneBoundOfFourCrawlerAgents(string $carries, array $ips): void
    {
        foreach ([null, new ArrayStore()] as $store) {
            $sent = [];
            $core = self::forwardedFor(self::botsAddress($sent, $store));
            foreach ($ips as $s => $ip) {
                for ($n = 1; $n <= 5; $n++) {
                    $lookup = $core->evaluate(['X-Forwarded-For' => $ip], self::crawler("{$s}.{$n}"));
                    self::assertSame($ip, $lookup?->ip, 'the lookup carries the address as selected');
                }
            }
            $reached = array_values(array_unique(array_filter($sent)));
            self::assertCount(Core::MAX_AGENTS_PER_ADDRESS, $reached, $store === null ? 'in memory' : 'in a store');
            self::assertSame(
                [self::crawler('0.1'), self::crawler('0.2'), self::crawler('0.3'), self::crawler('0.4')],
                $reached,
            );
        }
    }

    public function testAnAgentTheBoundHoldsIsSentAgainFromAnotherSpelling(): void
    {
        $sent = [];
        $core = self::forwardedFor(self::botsAddress($sent, null));
        $core->evaluate(['X-Forwarded-For' => '2A00:1450::1'], self::crawler('1'));
        $core->evaluate(['X-Forwarded-For' => '2a00:1450:0:0:0:0:0:1'], self::crawler('1'));
        self::assertSame([self::crawler('1'), self::crawler('1')], $sent);
    }

    private static function forwardedFor(Client $client): Core
    {
        $selectors = new Selectors(fn (array $request): RequestView => new RequestView(
            header: fn (string $name): ?string => $request[$name] ?? null,
            frameworkIp: fn (): string => '203.0.113.9',
        ));
        return new Core(
            new MwOptions(
                client: $client,
                blockCondition: ['isBot' => true],
                allowBots: true,
                onMissingField: 'ignore',
            ),
            $selectors->xff(),
        );
    }

    /**
     * An address answering `verified` to any agent that arrives, recording the agent each lookup
     * carried (null for none).
     *
     * @param list<?string> $sent
     */
    private static function botsAddress(array &$sent, ?CacheInterface $store): Client
    {
        $handler = function (RequestInterface $request) use (&$sent) {
            parse_str($request->getUri()->getQuery(), $query);
            $sent[] = $query['user_agent'] ?? null;
            $body = ['ip' => ltrim($request->getUri()->getPath(), '/'), 'is_vpn' => false, 'is_bot' => true];
            if (isset($query['user_agent'])) {
                $body['user_agent'] = ['agent' => 'Googlebot', 'kind' => 'bot', 'verdict' => 'verified'];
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
            : new Options(retries: 0, httpClient: $http, cacheStore: $store));
    }

    private static function crawler(string $n): string
    {
        return "Mozilla/5.0 (compatible; Examplebot/{$n})";
    }

    /**
     * What each POST /batch asked about, in order.
     *
     * @return list<array<string, mixed>>
     */
    private static function bodies(Stub $stub): array
    {
        return array_map(
            static fn (RequestInterface $request): array => json_decode((string) $request->getBody(), true),
            $stub->requests,
        );
    }
}
