<?php

declare(strict_types=1);

namespace VPNDetection\Tests;

use GuzzleHttp\RequestOptions;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use VPNDetection\Bogon;
use VPNDetection\Client;
use VPNDetection\ErrorKind;
use VPNDetection\Options;
use VPNDetection\Result;
use VPNDetection\VPNDetectionException;

/**
 * The PHP-specific API surface, as distinct from the shared conformance corpus
 * in ConformanceTest.
 */
final class ClientTest extends TestCase
{
    /** @var list<string> */
    private const ADDRS = [
        '9.9.9.1', '9.9.9.2', '9.9.9.3', '9.9.9.4', '9.9.9.5', '9.9.9.6',
        '9.9.9.7', '9.9.9.8', '9.9.9.9', '9.9.9.10', '9.9.9.11', '9.9.9.12',
    ];

    public function testIsBogonIsOnTheClientAndAgreesWithTheStandaloneStatic(): void
    {
        $data = json_decode(
            (string) file_get_contents(__DIR__ . '/../testdata/testdata.json'),
            true,
            512,
            JSON_THROW_ON_ERROR,
        );
        $client = new Client();
        foreach ($data['isBogon'] as $case) {
            self::assertSame($case['expect'], $client->isBogon($case['ip']), $case['ip']);
            self::assertSame(
                Bogon::isBogon($case['ip']),
                $client->isBogon($case['ip']),
                "{$case['ip']}: client and static disagree",
            );
        }
    }

    // The shared corpus pins present-versus-absent for SOME of the tier-gated
    // members, but not for every one of them, so a per-field slip in the mapper
    // can survive it. Mutating `is_hosting` to copy on truthiness rather than on
    // presence passed the whole corpus; this is what fails instead.
    public function testEveryTierGatedMemberKeepsFalseApartFromAbsent(): void
    {
        $flags = [
            'is_hosting' => 'isHosting', 'is_relay' => 'isRelay', 'is_tor' => 'isTor',
            'is_cdn' => 'isCdn', 'is_resproxy' => 'isResproxy', 'is_dcproxy' => 'isDcproxy',
            'is_mobproxy' => 'isMobproxy', 'is_ispproxy' => 'isIspproxy', 'is_pubproxy' => 'isPubproxy',
            'is_anycast' => 'isAnycast',
            'is_carrier' => 'isCarrier', 'is_satellite' => 'isSatellite', 'is_ssh' => 'isSsh',
            'is_smtp' => 'isSmtp', 'is_web' => 'isWeb', 'is_dns_resolver' => 'isDnsResolver',
            'is_bittorrent' => 'isBittorrent', 'is_bot' => 'isBot',
        ];
        $details = [
            'vpn' => 'vpn', 'hosting' => 'hosting', 'relay' => 'relay', 'tor' => 'tor', 'cdn' => 'cdn',
            'resproxy' => 'resproxy', 'dcproxy' => 'dcproxy', 'mobproxy' => 'mobproxy',
            'ispproxy' => 'ispproxy', 'pubproxy' => 'pubproxy', 'carrier' => 'carrier',
            'satellite' => 'satellite', 'ssh' => 'ssh', 'smtp' => 'smtp', 'dns_resolver' => 'dnsResolver',
            'bittorrent' => 'bittorrent', 'bot' => 'bot',
        ];

        $body = ['ip' => '9.9.9.1', 'is_vpn' => false];
        foreach (array_keys($flags) as $wire) {
            $body[$wire] = false;
        }
        foreach (array_keys($details) as $wire) {
            // An empty PHP array goes on the wire as `[]`, a list, not `{}`.
            $body[$wire] = new \stdClass();
        }
        $body['web'] = [];
        $present = self::lookupOnce($body);
        foreach ($flags as $wire => $property) {
            self::assertFalse($present->{$property}, "{$wire} answered false must stay false");
        }
        foreach ($details as $wire => $property) {
            self::assertNotNull($present->{$property}, "{$wire} answered {} must stay present");
            self::assertTrue($present->{$property}->isEmpty(), "{$wire} answered {} must be empty");
        }
        self::assertSame([], $present->web, 'web answered [] must stay an empty list');

        $absent = self::lookupOnce(['ip' => '9.9.9.1', 'is_vpn' => false]);
        foreach ($flags as $wire => $property) {
            self::assertNull($absent->{$property}, "{$wire} left out must stay null, not false");
        }
        foreach ($details as $wire => $property) {
            self::assertNull($absent->{$property}, "{$wire} left out must stay null, not empty");
        }
        foreach (['web', 'company', 'hostname', 'abuse'] as $property) {
            self::assertNull($absent->{$property}, "{$property} left out must stay null");
        }
    }

    public function testBatchConcurrencyIsConfigurablePerCall(): void
    {
        $stub = self::addressStub();
        $client = new Client(new Options(cache: false, httpClient: $stub->client));

        $client->lookupBatch(self::manyAddresses(), ['concurrency' => 3]);

        self::assertCount(7, $stub->calls, 'one request per chunk of 1000');
        self::assertLessThanOrEqual(3, $stub->peak, "peak in flight was {$stub->peak}");
        self::assertGreaterThan(1, $stub->peak, 'requests should still overlap');
    }

    public function testAPerCallConcurrencyOverridesTheClientDefault(): void
    {
        $stub = self::addressStub();
        // Instance default of 2, raised to 6 for this one batch.
        $client = new Client(new Options(cache: false, concurrency: 2, httpClient: $stub->client));

        $client->lookupBatch(self::manyAddresses(), ['concurrency' => 6]);

        self::assertGreaterThan(2, $stub->peak, "override ignored: peak was {$stub->peak}");
        self::assertLessThanOrEqual(6, $stub->peak, "peak in flight was {$stub->peak}");
    }

    public function testWithoutAnOverrideTheClientConcurrencyStillApplies(): void
    {
        $stub = self::addressStub();
        $client = new Client(new Options(cache: false, concurrency: 2, httpClient: $stub->client));

        $client->lookupBatch(self::manyAddresses());

        self::assertLessThanOrEqual(2, $stub->peak, "peak in flight was {$stub->peak}");
    }

    public function testRetriesAreConfigurablePerCall(): void
    {
        $stub = new Stub(Stub::lookups([
            '9.9.9.9' => ['status' => 500, 'body' => ['error' => 'lookup failed']],
        ]));
        $client = new Client(new Options(cache: false, retries: 0, httpClient: $stub->client));

        $this->expectException(VPNDetectionException::class);
        try {
            $client->lookup('9.9.9.9', ['retries' => 2]);
        } finally {
            // 1 initial attempt plus 2 retries, rather than the instance's 0.
            self::assertCount(3, $stub->calls);
        }
    }

    public function testABatchUsesItsOwnRetryCountForTheChunk(): void
    {
        $stub = new Stub(['/batch' => ['status' => 503, 'body' => ['error' => 'busy']]]);
        $client = new Client(new Options(retries: 0, httpClient: $stub->client));

        $answers = $client->lookupBatch(['9.9.9.1'], ['retries' => 1]);

        self::assertSame(['/batch', '/batch'], $stub->calls);
        self::assertInstanceOf(VPNDetectionException::class, $answers['9.9.9.1']);
        self::assertSame(503, $answers['9.9.9.1']->status);
    }

    public function testMyEntitlementUsesItsOwnRetryCount(): void
    {
        $path = '/api/v1/entitlement';
        $stub = new Stub([$path => [
            ['status' => 503, 'body' => ['error' => 'busy']],
            Stub::ok(self::ENTITLEMENT_BODY),
        ]]);
        $client = new Client(new Options(retries: 0, httpClient: $stub->client));

        self::assertSame(580, $client->myEntitlement(['retries' => 1])->usage->requests);
        self::assertSame([$path, $path], $stub->calls);
    }

    public function testARateLimitIsRetriedAfterTheDelayTheServerAskedFor(): void
    {
        $stub = new Stub(Stub::lookups([
            '9.9.9.9' => [
                [
                    'status' => 429,
                    'headers' => ['Retry-After' => '2'],
                    'body' => ['error' => 'rate limit exceeded'],
                ],
                Stub::ok(['ip' => '9.9.9.9', 'is_vpn' => true]),
            ],
        ]));
        $client = new Client(new Options(cache: false, retries: 1, httpClient: $stub->client));

        $result = $client->lookup('9.9.9.9');

        self::assertTrue($result->isVpn);
        // Scheduled rather than slept: a batch keeps moving while one address waits.
        self::assertSame([0, 2000], $stub->delays);
    }

    /**
     * Honored as given, 9223372036854775807 overflowed its milliseconds into a
     * float and the call died with a raw TypeError, and 9223372036854775 held it
     * for millennia (4.3.1, measured 2026-09-23). Past 2**31 - 1 ms it waits the
     * backoff instead, still a rate limit.
     */
    public function testARetryAfterPastTheBoundWaitsTheBackoff(): void
    {
        $cases = [
            '2147483' => 2_147_483_000,
            '2147484' => 250,
            '9223372036854775' => 250,
            '9223372036854775807' => 250,
            '009223372036854775807' => 250,
        ];
        foreach ($cases as $retryAfter => $delay) {
            $stub = new Stub(Stub::lookups([
                '9.9.9.9' => [
                    [
                        'status' => 429,
                        'headers' => ['Retry-After' => (string) $retryAfter],
                        'body' => ['error' => 'rate limit exceeded'],
                    ],
                    Stub::ok(['ip' => '9.9.9.9', 'is_vpn' => true]),
                ],
            ]));
            $client = new Client(new Options(cache: false, retries: 1, httpClient: $stub->client));

            self::assertTrue($client->lookup('9.9.9.9')->isVpn, "Retry-After: {$retryAfter}");
            self::assertSame([0, $delay], $stub->delays, "Retry-After: {$retryAfter}");
        }
    }

    public function testA429WithoutRetryAfterIsASpentQuotaAndIsNotRetried(): void
    {
        $stub = new Stub(Stub::lookups([
            '9.9.9.9' => ['status' => 429, 'body' => ['error' => 'request quota exceeded']],
        ]));
        $client = new Client(new Options(cache: false, retries: 3, httpClient: $stub->client));

        try {
            $client->lookup('9.9.9.9');
            self::fail('expected a failure');
        } catch (VPNDetectionException $e) {
            self::assertSame(ErrorKind::QuotaExceeded, $e->kind);
        }
        self::assertCount(1, $stub->calls, 'a spent quota must not be hammered');
    }

    /**
     * A lookup with no key past its address's quota is a 429 with no `Retry-After`, a lookup's and
     * a batch's whole call alike: sent once whatever `retries` says, `quota_exceeded`, and the
     * API's own message, which says where a free key is, reaches the caller.
     */
    public function testASpentKeylessQuotaIsSentOnceAndKeepsTheApisMessage(): void
    {
        $message = 'this address\'s quota without an API key is used until it resets; a free key answers on: '
            . 'https://app.vpndetection.io/auth/signup?utm_source=api&utm_medium=referral&utm_campaign=keyless-limit';
        $origin = new Origin(['spent' => $message]);
        try {
            $client = new Client(new Options(baseUrl: $origin->baseUrl, cache: false, retries: 3));

            try {
                $client->lookup('9.9.9.9');
                self::fail('expected a failure');
            } catch (VPNDetectionException $e) {
                self::assertSame(ErrorKind::QuotaExceeded, $e->kind);
                self::assertFalse($e->isRetryable());
                self::assertSame(429, $e->status);
                self::assertSame($message, $e->getMessage());
            }
            self::assertCount(1, $origin->requestsTo('/9.9.9.9'), 'a lookup is sent once');

            $got = $client->lookupBatch(['9.9.9.8']);
            self::assertSame(['9.9.9.8'], array_map(strval(...), array_keys($got)));
            $entry = $got['9.9.9.8'];
            self::assertInstanceOf(VPNDetectionException::class, $entry);
            self::assertSame(ErrorKind::QuotaExceeded, $entry->kind);
            self::assertFalse($entry->isRetryable());
            self::assertSame($message, $entry->getMessage());
            self::assertCount(1, $origin->requestsTo('/batch'), 'a batch is sent once');
            self::assertCount(2, $origin->requests(), 'nothing else was sent');
        } finally {
            $origin->stop();
        }
    }

    public function testAnyOther4xxIsAClientErrorAndIsNotRetried(): void
    {
        foreach ([404, 409, 418, 451] as $status) {
            $stub = new Stub(Stub::lookups([
                '9.9.9.9' => ['status' => $status, 'body' => ['rc' => 'NOT_FOUND']],
            ]));
            $client = new Client(new Options(cache: false, retries: 3, httpClient: $stub->client));

            try {
                $client->lookup('9.9.9.9');
                self::fail("expected a failure for {$status}");
            } catch (VPNDetectionException $e) {
                self::assertSame(ErrorKind::BadRequest, $e->kind, (string) $status);
                self::assertFalse($e->isRetryable(), (string) $status);
            }
            self::assertCount(1, $stub->calls, "{$status} must not be retried");
        }
    }

    public function testATransportFailureIsRetriedAndReportedAsNetwork(): void
    {
        $stub = new Stub(Stub::lookups(['9.9.9.9' => Stub::transportFailure()]));
        $client = new Client(new Options(cache: false, retries: 2, httpClient: $stub->client));

        try {
            $client->lookup('9.9.9.9');
            self::fail('expected a failure');
        } catch (VPNDetectionException $e) {
            self::assertSame(ErrorKind::Network, $e->kind);
            self::assertStringContainsString('connection refused', $e->getMessage());
        }
        self::assertCount(3, $stub->calls);
    }

    /**
     * The date parser reads English as well as dates, so a value that is neither
     * a count of seconds nor an HTTP date held the call: `-1` an hour, `x` eleven
     * hours, `tomorrow` until midnight (4.5.0, measured 2026-10-07). It is a spent
     * quota, as a word always was.
     */
    public function testARetryAfterThatIsNeitherSecondsNorAnHttpDateIsASpentQuota(): void
    {
        $none = ['-1', 'x', 'tomorrow', '+1 day', 'noon', 'next week', 'soon', '1e400'];
        // Nor is a count no int holds.
        array_push($none, '9223372036854775808', '18446744073709551616', '99999999999999999999999');
        foreach ($none as $retryAfter) {
            $refused = [
                'status' => 429,
                'headers' => ['Retry-After' => $retryAfter],
                'body' => ['error' => 'rate limit exceeded'],
            ];
            $stub = new Stub([
                '/9.9.9.9' => $refused,
                '/api/v1/database/download' => [
                    'status' => 302,
                    'headers' => ['Location' => 'https://storage.invalid/blob'],
                ],
                '/blob' => $refused,
            ]);
            $client = new Client(new Options(apiKey: 'k', cache: false, retries: 2, httpClient: $stub->client));
            $calls = [
                'API' => static fn () => $client->lookup('9.9.9.9'),
                'object storage' => static fn () => $client->database->downloadBytes('vpn_ip_v1', 'mmdb'),
            ];
            foreach ($calls as $from => $call) {
                try {
                    $call();
                    self::fail("{$from}, Retry-After: {$retryAfter}: answered");
                } catch (VPNDetectionException $e) {
                    self::assertSame(ErrorKind::QuotaExceeded, $e->kind, "{$from}, Retry-After: {$retryAfter}");
                    self::assertNull($e->retryAfterSeconds, "{$from}, Retry-After: {$retryAfter}");
                }
            }
            // One request each, never retried: the lookup, then the link and the blob.
            self::assertSame(
                ['/9.9.9.9', '/api/v1/database/download', '/blob'],
                $stub->calls,
                "Retry-After: {$retryAfter}",
            );
        }
    }

    /**
     * A day its month lacks parses as the next month's, so a 429 dated 31
     * November was waited out until 1 December (4.10.0). It is a spent quota,
     * as any other date that is none.
     */
    public function testARetryAfterNamingADayThatDoesNotExistIsASpentQuota(): void
    {
        foreach ([
            'Sun, 31 Nov 2099 08:49:37 GMT',
            'Mon, 30 Feb 2099 08:49:37 GMT',
            'Sunday, 31-Nov-99 08:49:37 GMT',
            'Sun Nov 31 08:49:37 2099',
        ] as $retryAfter) {
            $stub = new Stub(['/9.9.9.9' => [
                'status' => 429,
                'headers' => ['Retry-After' => $retryAfter],
                'body' => ['error' => 'rate limit exceeded'],
            ]]);
            $client = new Client(new Options(apiKey: 'k', cache: false, retries: 2, httpClient: $stub->client));
            try {
                $client->lookup('9.9.9.9');
                self::fail("Retry-After: {$retryAfter}: answered");
            } catch (VPNDetectionException $e) {
                self::assertSame(ErrorKind::QuotaExceeded, $e->kind, "Retry-After: {$retryAfter}");
            }
            self::assertCount(1, $stub->calls, "Retry-After: {$retryAfter}");
        }
    }

    /** An empty `error` said nothing and hid the `rc` beside it (4.10.0). */
    public function testAnEmptyErrorLeavesTheRcAsTheMessage(): void
    {
        $stub = new Stub(['/9.9.9.9' => ['status' => 429, 'body' => ['error' => '', 'rc' => 'QUOTA_EXCEEDED']]]);
        $client = new Client(new Options(apiKey: 'k', cache: false, httpClient: $stub->client));
        try {
            $client->lookup('9.9.9.9');
            self::fail('answered');
        } catch (VPNDetectionException $e) {
            self::assertSame('QUOTA_EXCEEDED', $e->getMessage());
        }
    }

    /**
     * A key of blanks alone went out as `Authorization: Bearer` and the blanks,
     * which reads as a wrong key rather than none, and a padded one padded
     * (4.10.0).
     */
    public function testTheKeyIsTrimmedAndBlanksAloneAreNoKey(): void
    {
        foreach (['   ' => '', "\t" => '', " k\t" => 'Bearer k', "k\n" => 'Bearer k'] as $key => $sent) {
            $stub = new Stub(['/9.9.9.9' => Stub::ok(['ip' => '9.9.9.9', 'is_vpn' => false])]);
            (new Client(new Options(apiKey: $key, cache: false, httpClient: $stub->client)))->lookup('9.9.9.9');
            self::assertSame($sent, $stub->requests[0]->getHeaderLine('Authorization'), json_encode($key));
        }
    }

    /**
     * Guzzle refuses a header holding a control character, so every call failed
     * with its raw InvalidArgumentException and nothing sent (4.10.0).
     */
    public function testAKeyHoldingAControlCharacterIsRefusedWhereItIsSet(): void
    {
        foreach (["k\x01ey", "k\r\nX-Injected: 1", "k\x00ey", "k\x7Fey"] as $key) {
            try {
                new Options(apiKey: $key);
                self::fail(json_encode($key) . ': accepted');
            } catch (InvalidArgumentException $e) {
                self::assertStringContainsString('control character', $e->getMessage());
            }
        }
    }

    // A day of the week that did not match the date moved it to that day, days past the date.
    public function testARetryAfterDateIsReadByItsNumbersNotItsDayOfTheWeek(): void
    {
        $when = time() + 3600;
        $wrong = $when + 2 * 86400;
        foreach ([
            'IMF-fixdate' => gmdate('D', $wrong) . gmdate(', d M Y H:i:s \G\M\T', $when),
            'RFC 850' => gmdate('l', $wrong) . gmdate(', d-M-y H:i:s \G\M\T', $when),
            'asctime' => gmdate('D ', $wrong) . gmdate('M ', $when) . sprintf('%2d', (int) gmdate('j', $when))
                . gmdate(' H:i:s Y', $when),
        ] as $form => $retryAfter) {
            $stub = new Stub(['/api/v1/database/list' => [
                'status' => 429,
                'headers' => ['Retry-After' => $retryAfter],
                'body' => ['rc' => 'RATE_LIMITED'],
            ]]);
            try {
                (new Client(new Options(retries: 0, httpClient: $stub->client)))->database->list();
                self::fail("{$form}: answered");
            } catch (VPNDetectionException $e) {
                self::assertGreaterThanOrEqual(3590, $e->retryAfterSeconds, "{$form}: {$retryAfter}");
                self::assertLessThanOrEqual(3600, $e->retryAfterSeconds, "{$form}: {$retryAfter}");
            }
        }
    }

    /**
     * Every form RFC 9110 has a recipient accept is a throttle, read as GMT. An
     * asctime date says no zone, and was read in the process's default one.
     */
    public function testEveryFormOfHttpDateIsReadAsGmt(): void
    {
        $zone = date_default_timezone_get();
        date_default_timezone_set('Asia/Karachi');
        try {
            $when = time() + 120;
            $forms = [
                'IMF-fixdate' => gmdate('D, d M Y H:i:s \G\M\T', $when),
                'RFC 850' => gmdate('l, d-M-y H:i:s \G\M\T', $when),
                'asctime' => gmdate('D M ', $when) . sprintf('%2d', (int) gmdate('j', $when))
                    . gmdate(' H:i:s Y', $when),
            ];
            foreach ($forms as $form => $retryAfter) {
                $stub = new Stub(Stub::lookups(['9.9.9.9' => [
                    'status' => 429,
                    'headers' => ['Retry-After' => $retryAfter],
                    'body' => ['error' => 'rate limit exceeded'],
                ]]));
                try {
                    (new Client(new Options(cache: false, retries: 0, httpClient: $stub->client)))
                        ->lookup('9.9.9.9');
                    self::fail("{$form}: answered");
                } catch (VPNDetectionException $e) {
                    self::assertSame(ErrorKind::RateLimited, $e->kind, "{$form}: {$retryAfter}");
                    self::assertGreaterThanOrEqual(115, $e->retryAfterSeconds, "{$form}: {$retryAfter}");
                    self::assertLessThanOrEqual(120, $e->retryAfterSeconds, "{$form}: {$retryAfter}");
                }
            }
        } finally {
            date_default_timezone_set($zone);
        }
    }

    /**
     * Read after the retried attempt, an answer that was not the shape the models
     * declare escaped as a raw TypeError or InvalidArgumentException, and one that
     * was not JSON at all was never retried (4.5.0, measured 2026-10-07).
     */
    public function testAnAnswerACallCannotReadIsARetriedServerError(): void
    {
        $calls = [
            '/9.9.9.9' => static fn (Client $c) => $c->lookup('9.9.9.9'),
            '/myip' => static fn (Client $c) => $c->myIp(),
            '/api/v1/entitlement' => static fn (Client $c) => $c->myEntitlement(),
            '/api/v1/database/list' => static fn (Client $c) => $c->database->list(),
            '/api/v1/database/metadata' => static fn (Client $c) => $c->database->metadata('vpn_ip_v1'),
            '/api/v1/database/checksum' => static fn (Client $c) => $c->database->checksums('vpn_ip_v1', 'mmdb'),
            '/api/v1/database/downloads' => static fn (Client $c) => $c->database->downloads(),
            '/api/v1/database/download' => static fn (Client $c) => $c->database->downloadUrl('vpn_ip_v1', 'mmdb'),
        ];
        $bodies = [
            'an HTML page' => ['<html>gateway</html>', 'text/html'],
            'a cut-off body' => ['{"databases":[', 'application/json'],
            'an empty body' => ['', 'application/json'],
            'an array' => ['[]', 'application/json'],
            'a string' => ['"x"', 'application/json'],
            'null' => ['null', 'application/json'],
            'an empty object' => ['{}', 'application/json'],
            'members of the wrong type' => [
                '{"databases":{},"checksums":[],"downloads":"x","schema":"x","apikey":"x","plan":"x","usage":"x"}',
                'application/json',
            ],
            'entries without their members' => [
                '{"databases":[{}],"checksums":{},"downloads":[{}],"apikey":{},"plan":{},"usage":{}}',
                'application/json',
            ],
        ];
        foreach ($calls as $path => $call) {
            foreach ($bodies as $name => [$body, $type]) {
                $stub = new Stub([$path => [
                    'status' => 200,
                    'headers' => ['Content-Type' => $type],
                    'body' => $body,
                ]]);
                $client = new Client(new Options(apiKey: 'k', cache: false, retries: 2, httpClient: $stub->client));
                try {
                    $call($client);
                    self::fail("{$path}, {$name}: returned an answer");
                } catch (VPNDetectionException $e) {
                    self::assertSame(ErrorKind::ServerError, $e->kind, "{$path}, {$name}");
                    self::assertSame(200, $e->status, "{$path}, {$name}: the status");
                }
                self::assertCount(3, $stub->calls, "{$path}, {$name}: retried like an outage");
            }
        }
    }

    /**
     * A chunk whose answer could not be read was never retried, and the batch
     * handed back null for every address in it (4.5.0, measured 2026-10-07).
     */
    public function testABatchAnswerItCannotReadIsEveryAddressesRetriedServerError(): void
    {
        $bodies = [
            'an HTML page' => '<html>gateway</html>',
            'a cut-off body' => '{"results":{',
            'an empty body' => '',
            'an array' => '[]',
            'a string' => '"x"',
            'null' => 'null',
            'an empty object' => '{}',
            'no errors member' => '{"results":{}}',
            'members of the wrong type' => '{"results":"x","errors":"x"}',
        ];
        foreach ($bodies as $name => $body) {
            $stub = new Stub(['/batch' => ['status' => 200, 'body' => $body]]);
            $client = new Client(new Options(cache: false, retries: 2, httpClient: $stub->client));

            $answers = $client->lookupBatch(['9.9.9.1', '9.9.9.2']);

            self::assertSame(['9.9.9.1', '9.9.9.2'], array_keys($answers), $name);
            foreach ($answers as $ip => $answer) {
                self::assertInstanceOf(VPNDetectionException::class, $answer, "{$name}: {$ip}");
                self::assertSame(ErrorKind::ServerError, $answer->kind, "{$name}: {$ip}");
                self::assertSame(200, $answer->status, "{$name}: {$ip}");
            }
            self::assertCount(3, $stub->calls, "{$name}: retried like an outage");
        }
    }

    public function testABatchEntryItCannotReadFailsThatAddressAlone(): void
    {
        $stub = new Stub(['/batch' => Stub::ok([
            'results' => [
                '9.9.9.1' => ['ip' => '9.9.9.1', 'is_vpn' => true],
                '9.9.9.2' => [],
                '9.9.9.3' => 'x',
            ],
            'errors' => (object) [],
        ])]);
        $client = new Client(new Options(retries: 2, httpClient: $stub->client));

        $answers = $client->lookupBatch(['9.9.9.1', '9.9.9.2', '9.9.9.3', '9.9.9.4']);

        self::assertInstanceOf(Result::class, $answers['9.9.9.1']);
        self::assertTrue($answers['9.9.9.1']->isVpn);
        foreach (['9.9.9.2', '9.9.9.3', '9.9.9.4'] as $ip) {
            self::assertInstanceOf(VPNDetectionException::class, $answers[$ip], $ip);
            self::assertSame(ErrorKind::ServerError, $answers[$ip]->kind, $ip);
            self::assertSame(200, $answers[$ip]->status, $ip);
        }
        self::assertCount(1, $stub->calls, 'an entry is never retried on its own');
        // Only the answer it could read was cached.
        $client->lookupBatch(['9.9.9.1']);
        self::assertCount(1, $stub->calls);
    }

    public function testABatchErrorItCannotReadFailsThatAddressAlone(): void
    {
        $unreadable = [
            ['status' => 'abc', 'error' => 'x'],
            ['status' => 99, 'error' => 'x'],
            ['status' => 1000, 'error' => 'x'],
            ['status' => new \stdClass(), 'error' => 'x'],
            ['status' => 429, 'error' => new \stdClass()],
            ['status' => 429, 'error' => [1]],
        ];
        foreach ($unreadable as $error) {
            $why = json_encode($error, JSON_THROW_ON_ERROR);
            $stub = new Stub(['/batch' => Stub::ok([
                'results' => ['9.9.9.1' => ['ip' => '9.9.9.1', 'is_vpn' => true]],
                'errors' => ['9.9.9.2' => $error],
            ])]);
            $client = new Client(new Options(cache: false, retries: 2, httpClient: $stub->client));

            $answers = $client->lookupBatch(['9.9.9.1', '9.9.9.2']);

            self::assertInstanceOf(Result::class, $answers['9.9.9.1'], $why);
            self::assertInstanceOf(VPNDetectionException::class, $answers['9.9.9.2'], $why);
            self::assertSame(ErrorKind::ServerError, $answers['9.9.9.2']->kind, $why);
            self::assertSame(200, $answers['9.9.9.2']->status, $why);
            self::assertCount(1, $stub->calls, $why);
        }
    }

    public function testAnUnknownPerCallOptionIsRejectedRatherThanIgnored(): void
    {
        $client = new Client();

        $this->expectException(InvalidArgumentException::class);
        $client->lookupBatch(['1.1.1.1'], ['concurency' => 4]);
    }

    // A batch that can put no chunk in flight never finishes, so this has to be
    // refused before any request rather than discovered by a caller left waiting.
    public function testAConcurrencyBelowOneIsRefusedBeforeAnyRequest(): void
    {
        $stub = self::addressStub();
        $client = new Client(new Options(cache: false, httpClient: $stub->client));

        foreach ([0, -1] as $bad) {
            try {
                $client->lookupBatch(['9.9.9.1', '9.9.9.2'], ['concurrency' => $bad]);
                self::fail("concurrency {$bad} was accepted");
            } catch (InvalidArgumentException $e) {
                self::assertStringContainsString('concurrency', $e->getMessage());
            }
            try {
                new Options(concurrency: $bad);
                self::fail("a client concurrency of {$bad} was accepted");
            } catch (InvalidArgumentException) {
            }
        }
        self::assertSame([], $stub->calls);
    }

    /**
     * Through 4.11.2 a per-call `retries` of -1 was read as none, anything but an
     * int failed the call as a raw TypeError, a NaN or fractional `concurrency`
     * was taken, and a bogon, a cache hit or a bogon-only batch answered any of
     * them. Each is refused where it is set, before anything can answer.
     */
    public function testABadPerCallRetryCountOrConcurrencyIsRefusedBeforeAnythingAnswers(): void
    {
        $stub = self::addressStub();
        $client = new Client(new Options(httpClient: $stub->client));
        $client->lookup('9.9.9.1');
        self::assertCount(1, $stub->calls);

        $bad = [-1, NAN, INF, 1.5, 2.0, '2', 'x', '', [], true, new \stdClass()];
        $calls = [
            'lookup' => static fn (array $o): mixed => $client->lookup('9.9.9.2', $o),
            'a bogon' => static fn (array $o): mixed => $client->lookup('127.0.0.1', $o),
            'a cache hit' => static fn (array $o): mixed => $client->lookup('9.9.9.1', $o),
            'myIp' => static fn (array $o): mixed => $client->myIp($o),
            'myEntitlement' => static fn (array $o): mixed => $client->myEntitlement($o),
            'lookupBatch' => static fn (array $o): mixed => $client->lookupBatch(['9.9.9.3', '9.9.9.4'], $o),
            'a bogon-only batch' => static fn (array $o): mixed => $client->lookupBatch(['10.0.0.1'], $o),
        ];
        $batches = ['lookupBatch', 'a bogon-only batch'];
        foreach ($calls as $name => $call) {
            foreach ($bad as $value) {
                $options = [['retries' => $value]];
                if (in_array($name, $batches, true)) {
                    $options[] = ['concurrency' => $value];
                }
                foreach ($options as $option) {
                    $label = $name . ' ' . key($option) . ' ' . var_export($value, true);
                    try {
                        $call($option);
                        self::fail("{$label} was accepted");
                    } catch (InvalidArgumentException $e) {
                        self::assertStringContainsString((string) key($option), $e->getMessage(), $label);
                    }
                }
            }
        }
        self::assertCount(1, $stub->calls);

        // An int in range, and null for unset, still read.
        self::assertInstanceOf(Result::class, $client->lookup('9.9.9.5', ['retries' => 0]));
        self::assertInstanceOf(Result::class, $client->lookup('9.9.9.6', ['retries' => null]));
        self::assertCount(2, $client->lookupBatch(['9.9.9.7', '9.9.9.8'], ['retries' => 1, 'concurrency' => 1]));
        self::assertCount(2, $client->lookupBatch(['9.9.9.9', '9.9.9.10'], ['concurrency' => null]));
    }

    public function testConcurrencyIsNotAcceptedOnASingleLookup(): void
    {
        $client = new Client();

        $this->expectException(InvalidArgumentException::class);
        $client->lookup('1.1.1.1', ['concurrency' => 4]);
    }

    public function testTheCacheEvictsTheLeastRecentlyUsedAddress(): void
    {
        $stub = self::addressStub();
        $client = new Client(new Options(cacheMaxSize: 2, httpClient: $stub->client));

        $client->lookup('9.9.9.1');
        $client->lookup('9.9.9.2');
        $client->lookup('9.9.9.1');
        $client->lookup('9.9.9.3');
        self::assertCount(3, $stub->calls);

        // 9.9.9.1 was used again so 9.9.9.2 is the one that went.
        $client->lookup('9.9.9.1');
        self::assertCount(3, $stub->calls);
        $client->lookup('9.9.9.2');
        self::assertCount(4, $stub->calls);
    }

    public function testACachedAnswerExpires(): void
    {
        $stub = self::addressStub();
        $client = new Client(new Options(cacheTtlSeconds: 0.05, httpClient: $stub->client));

        $client->lookup('9.9.9.1');
        $client->lookup('9.9.9.1');
        self::assertCount(1, $stub->calls);

        usleep(60_000);
        $client->lookup('9.9.9.1');
        self::assertCount(2, $stub->calls);
    }

    // Under PHP-FPM every request builds its own client, so a store is the only
    // cache a second request can see: here, two clients stand for two requests.
    public function testAStoreSharesAnswersBetweenClients(): void
    {
        $stub = self::addressStub();
        $store = new ArrayStore();
        $first = new Client(new Options(apiKey: 'k', cacheStore: $store, httpClient: $stub->client));
        $second = new Client(new Options(apiKey: 'k', cacheStore: $store, httpClient: $stub->client));

        $answer = $first->lookup('9.9.9.1');
        $again = $second->lookup('9.9.9.1');

        self::assertCount(1, $stub->calls);
        self::assertSame($answer->raw, $again->raw);
        self::assertSame('9.9.9.1', $again->ip);
        self::assertFalse($again->isVpn);
        self::assertSame([3600], $store->ttls);
    }

    // Two keys can be on different plans, entitled to different fields.
    public function testAStoreKeepsTwoKeysApart(): void
    {
        $stub = self::addressStub();
        $store = new ArrayStore();
        (new Client(new Options(apiKey: 'a', cacheStore: $store, httpClient: $stub->client)))->lookup('9.9.9.1');
        (new Client(new Options(apiKey: 'b', cacheStore: $store, httpClient: $stub->client)))->lookup('9.9.9.1');
        (new Client(new Options(cacheStore: $store, httpClient: $stub->client)))->lookup('9.9.9.1');

        self::assertCount(3, $stub->calls);
        self::assertCount(3, $store->values);
    }

    public function testAStoreKeepsTwoBaseUrlsApart(): void
    {
        $store = new ArrayStore();
        $stub = self::addressStub();
        foreach (['one', 'two', 'one'] as $name) {
            $client = new Client(new Options(
                apiKey: 'k',
                baseUrl: "https://{$name}.example.test",
                cacheStore: $store,
                httpClient: $stub->client,
            ));
            self::assertSame('9.9.9.1', $client->lookup('9.9.9.1')->ip);
        }
        self::assertCount(2, $stub->requests);
        self::assertSame('one.example.test', $stub->requests[0]->getUri()->getHost());
        self::assertSame('two.example.test', $stub->requests[1]->getUri()->getHost());
    }

    public function testAStoreKeyIsPortableAndHoldsNothingInTheClear(): void
    {
        $stub = self::addressStub();
        $store = new ArrayStore();
        (new Client(new Options(apiKey: 'secret-key', cacheStore: $store, httpClient: $stub->client)))
            ->lookup('9.9.9.1');

        $key = (string) array_key_first($store->values);
        self::assertMatchesRegularExpression('/^[A-Za-z0-9_.]{1,64}$/', $key);
        self::assertStringNotContainsString('secret-key', $key);
        self::assertStringNotContainsString('9.9.9.1', $key);
    }

    public function testABatchReadsTheStoreOnceAndFillsIt(): void
    {
        $stub = self::addressStub();
        $store = new ArrayStore();
        (new Client(new Options(apiKey: 'k', cacheStore: $store, httpClient: $stub->client)))->lookup('9.9.9.1');

        $batch = (new Client(new Options(apiKey: 'k', cacheStore: $store, httpClient: $stub->client)))
            ->lookupBatch(['9.9.9.1', '9.9.9.2', '9.9.9.3', '10.0.0.1']);

        self::assertSame(['/9.9.9.1', '/batch'], $stub->calls);
        self::assertSame(['9.9.9.2', '9.9.9.3'], json_decode((string) $stub->requests[1]->getBody(), true)['ips']);
        self::assertSame(2, $store->reads, 'one read for the lookup, one for the whole batch');
        self::assertSame('9.9.9.1', $batch['9.9.9.1']->ip);

        (new Client(new Options(apiKey: 'k', cacheStore: $store, httpClient: $stub->client)))->lookup('9.9.9.3');
        self::assertCount(2, $stub->calls);
    }

    public function testAFailingStoreIsAMissAndNeverAFailedLookup(): void
    {
        $stub = self::addressStub();
        $store = new ArrayStore();
        $store->failing = true;
        $client = new Client(new Options(cacheStore: $store, httpClient: $stub->client));

        self::assertSame('9.9.9.1', $client->lookup('9.9.9.1')->ip);
        self::assertSame('9.9.9.2', $client->lookupBatch(['9.9.9.2'])['9.9.9.2']->ip);
        self::assertCount(2, $stub->calls);
    }

    // An entry another release wrote, or one the store mangled, is a miss.
    public function testAnEntryTheClientCannotReadIsAMiss(): void
    {
        $stub = self::addressStub();
        $store = new ArrayStore();
        (new Client(new Options(cacheStore: $store, httpClient: $stub->client)))->lookup('9.9.9.1');
        foreach ([['is_vpn' => true], 'garbage', ['ip' => '9.9.9.1', 'is_vpn' => 'no']] as $bad) {
            $store->values[(string) array_key_first($store->values)] = $bad;
            self::assertSame(
                '9.9.9.1',
                (new Client(new Options(cacheStore: $store, httpClient: $stub->client)))->lookup('9.9.9.1')->ip,
            );
        }
        self::assertCount(4, $stub->calls);
    }

    public function testAStoreWithTheCacheOffIsRefused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new Options(cache: false, cacheStore: new ArrayStore());
    }

    // The database responses nest their payload, and a hand-written unwrap shape
    // is a claim nothing can check. `checksums` shipped broken in another SDK for
    // exactly that reason: it read a top-level `sha256` that is not there, and
    // returned nothing against a perfectly healthy API.
    public function testDatabaseResponsesAreUnwrappedAtTheRightDepth(): void
    {
        $stub = new Stub([
            '/api/v1/database/checksum' => Stub::ok([
                'id' => 'vpn_ip_extended_v1',
                'format' => 'mmdb',
                'checksums' => ['md5' => 'm', 'sha1' => 's1', 'sha256' => 's256', 'sha512' => 's512'],
            ]),
            // A license is held against the FAMILY, and the IDs a download takes
            // hang off `versions`. Reading an ID from the top level is how this
            // endpoint came to answer objects whose every typed field was null.
            '/api/v1/database/list' => Stub::ok([
                'databases' => [[
                    'base' => 'vpn_ip',
                    'name' => 'VPN IP',
                    'summary' => 'IP ranges observed as VPN infrastructure.',
                    'license_type' => 'standard',
                    'starts' => null,
                    'expires' => null,
                    'renews_at' => null,
                    'notice_due_at' => null,
                    'in_term' => true,
                    'standing' => 'licensed',
                    'open' => false,
                    'versions' => [[
                        'id' => 'vpn_ip_extended_v1',
                        'version' => 1,
                        'formats' => [['format' => 'mmdb', 'bytes' => 1234]],
                    ]],
                ]],
            ]),
            '/api/v1/database/downloads' => Stub::ok([
                'downloads' => [[
                    'dataset_id' => 'tor_ip_v1',
                    'format' => 'mmdb',
                    'outcome' => 'ok',
                    'sample' => false,
                    'open' => true,
                    'bytes' => 1234,
                    'http_status' => 200,
                    'apikey_id' => null,
                    'client_ip' => null,
                    'user_agent' => null,
                    'created' => '2026-09-02T10:11:12Z',
                ]],
            ]),
            '/api/v1/database/metadata' => Stub::ok([
                'id' => 'vpn_ip_extended_v1',
                'updated' => '2026-09-02',
                'entries' => 42,
                'schema' => ['mmdb' => [['name' => 'ip', 'type' => 'string']]],
                'sample' => ['mmdb' => [['ip' => '1.1.1.1', 'is_vpn' => false]]],
            ]),
        ]);
        $client = new Client(new Options(apiKey: 'k', httpClient: $stub->client));

        $sums = $client->database->checksums('vpn_ip_extended_v1', 'mmdb');
        self::assertSame('s256', $sums->sha256, 'the digest a caller wants must not be null');
        self::assertSame(['m', 's1', 's256', 's512'], [$sums->md5, $sums->sha1, $sums->sha256, $sums->sha512]);

        $databases = $client->database->list();
        self::assertCount(1, $databases);
        self::assertSame('vpn_ip', $databases[0]->base);
        self::assertSame('licensed', $databases[0]->standing);
        self::assertFalse($databases[0]->open);
        // An unlicensed family carries no license_type at all. The wrapper used to
        // declare this non-null, so any catalog containing one threw on decode.
        self::assertSame('standard', $databases[0]->licenseType);
        self::assertSame('vpn_ip_extended_v1', $databases[0]->versions[0]->id);
        self::assertSame(1234, $databases[0]->versions[0]->formats[0]->bytes);

        $downloads = $client->database->downloads();
        self::assertSame('ok', $downloads[0]->outcome);
        self::assertTrue($downloads[0]->open, 'a Tor IP download is of an Open database');
        self::assertSame('2026-09-02', $downloads[0]->created->format('Y-m-d'));

        $metadata = $client->database->metadata('vpn_ip_extended_v1');
        self::assertSame(42, $metadata->entries);
        self::assertSame('ip', $metadata->schema['mmdb'][0]->name);
        // A sample row has no schema to generate against, so it arrives as
        // stdClass while this property documents arrays. A caller following the
        // docblock wrote $row['ip'] and got a fatal.
        self::assertSame([['ip' => '1.1.1.1', 'is_vpn' => false]], $metadata->sample['mmdb']);
    }

    public function testDownloadUrlReturnsTheLinkWithoutFollowingIt(): void
    {
        $stub = new Stub([
            '/api/v1/database/download' => [
                'status' => 302,
                'headers' => ['Location' => 'https://example.invalid/vpn.mmdb?sig=x'],
            ],
        ]);
        $client = new Client(new Options(apiKey: 'k', httpClient: $stub->client));

        $url = $client->database->downloadUrl('vpn_ip_extended_v1', 'mmdb');

        self::assertSame('https://example.invalid/vpn.mmdb?sig=x', $url);
        // Following it would pull a multi-gigabyte dataset into memory.
        self::assertSame(['/api/v1/database/download'], $stub->calls);
    }

    public function testAKeyIsSentAsABearerTokenAndOmittedEntirelyWithoutOne(): void
    {
        $stub = new Stub(Stub::lookups(['9.9.9.1' => Stub::ok(['ip' => '9.9.9.1', 'is_vpn' => false])]));

        (new Client(new Options(apiKey: 'secret', httpClient: $stub->client)))->lookup('9.9.9.1');
        (new Client(new Options(httpClient: $stub->client)))->lookup('9.9.9.1');

        self::assertSame('Bearer secret', $stub->requests[0]->getHeaderLine('Authorization'));
        // A key must be absent rather than empty: `Authorization: Bearer ` is a credential nobody gave.
        self::assertFalse($stub->requests[1]->hasHeader('Authorization'));
        self::assertStringStartsWith('vpndetection-php/', $stub->requests[0]->getHeaderLine('User-Agent'));
        self::assertMatchesRegularExpression(
            '#^vpndetection-php/[^v ]\\S* php/#',
            $stub->requests[0]->getHeaderLine('User-Agent'),
            'the version is bare, never the tag with its v',
        );
        self::assertSame('', $stub->requests[0]->getUri()->getQuery(), 'the key never rides in the query');
    }

    /** @return iterable<string, array{0: class-string, 1: class-string}> */
    public static function wireModels(): iterable
    {
        $models = [
            'LookupResponse' => 'Result', 'ClassDetail' => 'ClassDetail', 'ProxyDetail' => 'ProxyDetail',
            'IspproxyDetail' => 'IspproxyDetail', 'PubproxyDetail' => 'PubproxyDetail', 'VpnDetail' => 'VpnDetail',
            'CarrierDetail' => 'CarrierDetail', 'SatelliteDetail' => 'SatelliteDetail', 'SshDetail' => 'SshDetail',
            'SmtpDetail' => 'SmtpDetail', 'WebDetail' => 'WebDetail', 'DnsResolverDetail' => 'DnsResolverDetail',
            'BitTorrentDetail' => 'BitTorrentDetail', 'BotDetail' => 'BotDetail',
            'UserAgentVerdict' => 'UserAgentVerdict', 'Location' => 'Location', 'Asn' => 'Asn',
            'Company' => 'Company', 'AbuseContact' => 'AbuseContact',
            'Database' => 'Database', 'DatabaseVersion' => 'DatabaseVersion',
            'DatabaseFormatSize' => 'DatabaseFormatSize', 'DatabaseMetadata' => 'DatabaseMetadata',
            'DatabaseMetadataColumn' => 'DatabaseMetadataColumn', 'DbChecksums' => 'DbChecksums',
            'Download' => 'Download', 'Entitlement' => 'Entitlement', 'EntitlementApikey' => 'EntitlementApikey',
            'EntitlementPlan' => 'EntitlementPlan', 'EntitlementUsage' => 'EntitlementUsage',
        ];
        foreach ($models as $wire => $ours) {
            yield $ours => ["VPNDetection\\Internal\\Model\\{$wire}", "VPNDetection\\{$ours}"];
        }
    }

    /**
     * The public classes are written by hand, so a member nobody copies is dropped with every other
     * test green.
     *
     * @param class-string $wire
     * @param class-string $ours
     */
    #[DataProvider('wireModels')]
    public function testEveryMemberThePinnedSpecServesIsOnThePublicClass(string $wire, string $ours): void
    {
        // `vpn.method` is deprecated and never returned.
        $unserved = $ours === \VPNDetection\VpnDetail::class ? ['method'] : [];
        $renamed = ['apikey_id' => 'apiKeyId'];
        $served = array_map(
            static fn (string $member): string => $renamed[$member]
                ?? lcfirst(str_replace('_', '', ucwords($member, '_'))),
            array_keys($wire::openAPITypes()),
        );
        $modeled = array_map(
            static fn (\ReflectionParameter $p): string => $p->getName(),
            (new \ReflectionMethod($ours, '__construct'))->getParameters(),
        );

        self::assertSame(
            [],
            array_values(array_diff($served, $modeled, $unserved)),
            "{$ours} lacks what the spec serves",
        );
    }

    public function testTheVersionInTheUserAgentDropsTheTagsV(): void
    {
        $bare = new \ReflectionMethod(Client::class, 'bare');

        self::assertSame('9.8.7', $bare->invoke(null, 'v9.8.7'));
        self::assertSame('9.8.7', $bare->invoke(null, '9.8.7'));
        self::assertSame('dev-main', $bare->invoke(null, 'dev-main'));
        self::assertSame('dev', $bare->invoke(null, 'dev'));
    }

    /** @param array<string, mixed> $body */
    private static function lookupOnce(array $body): \VPNDetection\Result
    {
        $stub = new Stub(Stub::lookups([$body['ip'] => Stub::ok($body)]));
        return (new Client(new Options(httpClient: $stub->client)))->lookup($body['ip']);
    }

    public function testApiCallsCarryATimeout(): void
    {
        $stub = new Stub(Stub::lookups(['1.1.1.1' => Stub::ok(['ip' => '1.1.1.1', 'is_vpn' => false])]));

        (new Client(new Options(timeout: 7.5, httpClient: $stub->client)))->lookup('1.1.1.1');

        // Guzzle defaults both to 0, meaning unlimited, so an unset option here
        // is a caller held until the process is killed.
        self::assertSame(7.5, $stub->options[0][RequestOptions::TIMEOUT]);
        self::assertSame(7.5, $stub->options[0][RequestOptions::CONNECT_TIMEOUT]);
    }

    // A transfer can be started from a whole http or https URL alone, and the link authorizes itself,
    // so the error for any other never says it.
    public function testARedirectToNoWholeUrlIsTheSameFaultAndIsNeverSaid(): void
    {
        foreach ([
            '/dl/x?sig=s1gnature',
            '//storage.example.test/x?sig=s1gnature',
            'x?sig=s1gnature',
            'storage.example.test:443/x?sig=s1gnature',
            'https:/x?sig=s1gnature',
            'https:x?sig=s1gnature',
            'https:///x?sig=s1gnature',
            'https://u@/x?sig=s1gnature',
            'https://storage.example.test:99999/x?sig=s1gnature',
            'ftp://storage.example.test/x?sig=s1gnature',
        ] as $link) {
            $stub = new Stub(['/api/v1/database/download' => ['status' => 302, 'headers' => ['Location' => $link]]]);
            $database = (new Client(new Options(apiKey: 'k', retries: 2, httpClient: $stub->client)))->database;

            foreach ([
                'downloadUrl' => static fn () => $database->downloadUrl('bogon_ip_v1', 'mmdb'),
                'downloadBytes' => static fn () => $database->downloadBytes('bogon_ip_v1', 'mmdb'),
            ] as $name => $call) {
                $stub->calls = [];
                try {
                    $call();
                    self::fail("{$name} took {$link}");
                } catch (VPNDetectionException $e) {
                    self::assertSame([ErrorKind::ServerError, 302], [$e->kind, $e->status], "{$name}: {$link}");
                    self::assertStringNotContainsString('s1gnature', (string) $e, "{$name}: {$link}");
                }
                self::assertSame(array_fill(0, 3, '/api/v1/database/download'), $stub->calls, "{$name}: {$link}");
            }
        }
    }

    public function testAWholeUrlOfAnySpellingIsHandedBack(): void
    {
        foreach (['http://h', 'HTTPS://Storage.example.test/x?a=1', 'https://u:p@[::1]:9000/x'] as $link) {
            $stub = new Stub(['/api/v1/database/download' => ['status' => 302, 'headers' => ['Location' => $link]]]);
            $client = new Client(new Options(apiKey: 'k', httpClient: $stub->client));

            self::assertSame($link, $client->database->downloadUrl('bogon_ip_v1', 'mmdb'));
        }
    }

    public function testATransferIsExemptFromTheWholeRequestTimeout(): void
    {
        $stub = new Stub([
            '/api/v1/database/download' => [
                'status' => 302,
                'headers' => ['Location' => 'https://storage.invalid/cdn_ip_v1.csv.gz'],
            ],
            '/cdn_ip_v1.csv.gz' => ['status' => 200, 'body' => 'payload'],
        ]);

        (new Client(new Options(apiKey: 'k', timeout: 7.5, httpClient: $stub->client)))
            ->database->downloadBytes('cdn_ip_v1', 'csvgz');

        $transfer = $stub->options[1];
        self::assertSame(0, $transfer[RequestOptions::TIMEOUT]);
        self::assertSame(7.5, $transfer[RequestOptions::CONNECT_TIMEOUT]);
    }

    public function testANegativeTimeoutIsRefused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new Options(timeout: -1);
    }

    /**
     * Guzzle refused these only once a request was built, so the client and the
     * call both took them and every call then failed (4.3.1, measured
     * 2026-09-23). Refused where set, having sent nothing.
     */
    public function testATimeoutNoAttemptCanMeetIsRefusedWhereItIsSet(): void
    {
        $stub = new Stub(Stub::lookups(['9.9.9.9' => Stub::ok(['ip' => '9.9.9.9', 'is_vpn' => false])]));
        $client = new Client(new Options(cache: false, httpClient: $stub->client));
        foreach ([NAN, INF, 0.0005, 9e15, 1e300] as $bad) {
            foreach (['client' => fn () => new Options(timeout: $bad),
                'call' => fn () => $client->lookup('9.9.9.9', ['timeout' => $bad])] as $where => $set) {
                try {
                    $set();
                    self::fail("{$where} took timeout {$bad}");
                } catch (InvalidArgumentException $e) {
                    self::assertStringContainsString('timeout', $e->getMessage());
                }
            }
        }
        self::assertCount(0, $stub->calls, 'and not one request was spent finding out');

        foreach ([0, 0.001, 8.9e15] as $good) {
            new Options(timeout: $good);
            self::assertFalse($client->lookup('9.9.9.9', ['timeout' => $good])->isVpn, "timeout {$good}");
        }
    }

    /**
     * A body stalled after the headers, and one trickled a byte every 20 ms so
     * that no single read ever waits long. A bound that stopped at the headers,
     * or bounded each read, would outlast both.
     *
     * @return array<string, array{array{stallSeconds?: int, trickleMs?: int}}>
     */
    public static function slowBodies(): array
    {
        return [
            'stalled' => [['stallSeconds' => 5]],
            'trickled' => [['trickleMs' => 20]],
        ];
    }

    /** @param array{stallSeconds?: int, trickleMs?: int} $body */
    #[DataProvider('slowBodies')]
    public function testAPerCallTimeoutBelowTheClientsFiresOnASlowBody(array $body): void
    {
        $calls = [
            'lookup' => static fn (Client $c, array $o): mixed => $c->lookup('9.9.9.9', $o),
            'myIp' => static fn (Client $c, array $o): mixed => $c->myIp($o),
            'myEntitlement' => static fn (Client $c, array $o): mixed => $c->myEntitlement($o),
            'lookupBatch' => static fn (Client $c, array $o): mixed
                => $c->lookupBatch(['9.9.9.9'], $o)['9.9.9.9'],
        ];

        foreach ($calls as $name => $call) {
            $timed = static fn (Client $c): mixed => $call($c, ['timeout' => 0.25]);
            Origin::assertTimesOut($body, 3.0, $timed, $name);
        }
    }

    // A per-call value written into something the client shares would pass the
    // test above and leave every later call on the wrong bound.
    /** @param array{stallSeconds?: int, trickleMs?: int} $body */
    #[DataProvider('slowBodies')]
    public function testWithoutAnOverrideTheClientsOwnTimeoutFiresOnASlowBody(array $body): void
    {
        Origin::assertTimesOut($body, 0.25, static fn (Client $c): mixed => $c->lookup('9.9.9.9'), 'lookup');
    }

    public function testAPerCallTimeoutBoundsEveryAttemptAndOnlyThatCall(): void
    {
        $stub = new Stub(Stub::lookups(['9.9.9.9' => Stub::transportFailure()]));
        $client = new Client(new Options(cache: false, retries: 1, timeout: 7.5, httpClient: $stub->client));

        foreach ([['timeout' => 2], []] as $options) {
            try {
                $client->lookup('9.9.9.9', $options);
                self::fail('expected a failure');
            } catch (VPNDetectionException) {
            }
        }

        // The retry keeps the call's bound rather than falling back to the client's.
        self::assertSame([2.0, 2.0, 7.5, 7.5], array_column($stub->options, RequestOptions::TIMEOUT));
        self::assertSame([2.0, 2.0, 7.5, 7.5], array_column($stub->options, RequestOptions::CONNECT_TIMEOUT));
    }

    public function testAPerCallTimeoutThatCannotBoundAnythingIsRefusedBeforeAnyRequest(): void
    {
        $stub = new Stub();
        $client = new Client(new Options(httpClient: $stub->client));

        foreach ([-1, '5'] as $bad) {
            try {
                $client->lookupBatch(['9.9.9.9'], ['timeout' => $bad]);
                self::fail('expected a refusal for ' . var_export($bad, true));
            } catch (InvalidArgumentException) {
            }
        }
        self::assertSame([], $stub->calls);
    }

    public function testAByteThatIsNotUtf8CostsABatchNoOtherAddress(): void
    {
        $stub = self::addressStub();
        $client = new Client(new Options(retries: 0, httpClient: $stub->client));

        $got = $client->lookupBatch(
            ['9.9.9.1', '9.9.9.2', "9.9.9.\xff"],
            ['userAgents' => ['9.9.9.1' => "Googlebot \xff"]],
        );

        self::assertSame('9.9.9.1', $got['9.9.9.1']->ip);
        self::assertSame('9.9.9.2', $got['9.9.9.2']->ip);
        self::assertSame(ErrorKind::BadRequest, $got["9.9.9.\xff"]->kind);
        $sent = json_decode((string) $stub->requests[0]->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame(['9.9.9.1', '9.9.9.2'], $sent['ips']);
        self::assertSame(['9.9.9.1' => "Googlebot \u{FFFD}"], $sent['user_agents']);
    }

    private static function addressStub(): Stub
    {
        $routes = [];
        foreach ([...self::ADDRS, ...self::manyAddresses()] as $ip) {
            $routes[$ip] = Stub::ok(['ip' => $ip, 'is_vpn' => false]);
        }
        return new Stub(Stub::lookups($routes));
    }

    /**
     * Enough addresses for seven chunks of the batch endpoint's 1000, so a
     * concurrency bound has something to bound: one request per chunk, and only
     * the chunks overlap.
     *
     * @return list<string>
     */
    private static function manyAddresses(): array
    {
        $addresses = [];
        for ($i = 0; $i < 6001; $i++) {
            $addresses[] = sprintf('9.%d.%d.%d', 1 + intdiv($i, 65536), intdiv($i, 256) % 256, $i % 256);
        }
        return $addresses;
    }
    private const ENTITLEMENT_BODY = [
        'org_id' => '85bb51e4-2eb6-4a31-8e4d-02ba8b98fe61',
        'apikey' => [
            'id' => '0ab424cc-7619-4dad-b027-afacdc2cedb0',
            'expires' => null,
            'allowed_cidrs' => [],
        ],
        'plan' => ['key' => 'max', 'name' => 'Max', 'tier' => 'max'],
        'usage' => [
            'requests' => 580,
            'quota' => 5000000,
            'hard_limit' => null,
            'window_start' => '2026-09-04T07:00:00Z',
            'window_end' => '2026-10-04T07:00:00Z',
        ],
    ];

    public function testMyIpClassifiesTheCallingAddress(): void
    {
        $stub = new Stub(['/myip' => Stub::ok(['ip' => '45.83.91.1', 'is_vpn' => true])]);
        $client = new Client(new Options(httpClient: $stub->client));

        $result = $client->myIp();

        self::assertSame('45.83.91.1', $result->ip);
        self::assertTrue($result->isVpn);
    }

    public function testMyIpIsNotCached(): void
    {
        // The cache is keyed by address, and which address this is IS the question.
        $stub = new Stub(['/myip' => Stub::ok(['ip' => '45.83.91.1', 'is_vpn' => true])]);
        $client = new Client(new Options(httpClient: $stub->client));

        $client->myIp();
        $client->myIp();

        self::assertCount(2, $stub->calls);
    }

    public function testMyEntitlementReportsThePlanAndTheUsage(): void
    {
        $stub = new Stub(['/api/v1/entitlement' => Stub::ok(self::ENTITLEMENT_BODY)]);
        $client = new Client(new Options(httpClient: $stub->client));

        $ent = $client->myEntitlement();

        self::assertSame('max', $ent->plan->key);
        self::assertSame('max', $ent->plan->tier);
        self::assertSame('Max', $ent->plan->name);
        self::assertSame(580, $ent->usage->requests);
        self::assertSame(5000000, $ent->usage->quota);
        // Null means NEVER stop, which is not the same as a limit of zero.
        self::assertNull($ent->usage->hardLimit);
        self::assertSame([], $ent->apikey->allowedCidrs);
    }

    public function testMyEntitlementIsNotCached(): void
    {
        // The whole point is what has been spent.
        $stub = new Stub(['/api/v1/entitlement' => Stub::ok(self::ENTITLEMENT_BODY)]);
        $client = new Client(new Options(httpClient: $stub->client));

        $client->myEntitlement();
        $client->myEntitlement();

        self::assertCount(2, $stub->calls);
    }

    public function testMyEntitlementSurfacesAnUnauthorizedKey(): void
    {
        $stub = new Stub([
            '/api/v1/entitlement' => ['status' => 401, 'body' => ['error' => 'invalid API key']],
        ]);
        $client = new Client(new Options(retries: 0, httpClient: $stub->client));

        $this->expectException(VPNDetectionException::class);
        $client->myEntitlement();
    }

}
