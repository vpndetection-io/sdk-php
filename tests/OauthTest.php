<?php

declare(strict_types=1);

namespace VPNDetection\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use Throwable;
use VPNDetection\ErrorKind;
use VPNDetection\Client;
use VPNDetection\DeviceAuthorization;
use VPNDetection\OauthAccessDeniedException;
use VPNDetection\OauthException;
use VPNDetection\OauthExpiredTokenException;
use VPNDetection\Options;
use VPNDetection\TokenResponse;
use VPNDetection\VPNDetectionException;

/**
 * The OAuth accessor against the shared corpus's oauth section, the
 * authorization code flow's vectors under oauth.deferred included.
 */
final class OauthTest extends TestCase
{
    private const BASE_URL = 'https://api.example.test';
    private const DEVICE_CODE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';

    // Satisfies every operation's required members at once.
    private const EVERY_REQUIRED_MEMBER = [
        'issuer' => self::BASE_URL,
        'authorization_endpoint' => self::BASE_URL . '/oauth/authorize',
        'token_endpoint' => self::BASE_URL . '/oauth/token',
        'device_code' => 'mo_dc_x',
        'user_code' => 'BCDF-GHJK',
        'verification_uri' => 'https://app.example.test/device',
        'expires_in' => 900,
        'interval' => 5,
        'access_token' => 'mo_at_x',
        'token_type' => 'Bearer',
        'client_id' => 'dcr_x',
        'client_id_issued_at' => 1792304178,
        'client_name' => 'Example CLI',
        'redirect_uris' => ['http://127.0.0.1/cb'],
        'token_endpoint_auth_method' => 'none',
    ];

    /** @var array<string, mixed> */
    private static array $corpus;

    public static function setUpBeforeClass(): void
    {
        self::$corpus = json_decode(
            (string) file_get_contents(__DIR__ . '/../testdata/testdata.json'),
            true,
            512,
            JSON_THROW_ON_ERROR,
        )['oauth'];
    }

    public function testNoOauthRequestCarriesTheApiKey(): void
    {
        $rule = self::$corpus['noCredential'];
        $stub = new OauthStub([['status' => 200, 'body' => self::EVERY_REQUIRED_MEMBER]]);
        $oauth = self::client($stub, $rule['apiKey'])->oauth;
        $stub->installClock($oauth);

        $device = $oauth->deviceAuthorization('vpndetection-cli', ['scope' => 'account.read']);
        $oauth->metadata();
        $oauth->exchangeDeviceCode('vpndetection-cli', 'mo_dc_x');
        $oauth->exchangeRefreshToken('vpndetection-cli', 'mo_rt_x');
        $oauth->exchangeAuthorizationCode('vpndetection-cli', 'mo_ac_x', str_repeat('v', 43), 'http://127.0.0.1/cb');
        $oauth->revoke('vpndetection-cli', 'mo_rt_x');
        $oauth->pollDeviceToken('vpndetection-cli', $device);
        $oauth->register(['http://127.0.0.1/cb'], ['clientName' => 'Example CLI']);

        self::assertCount(8, $stub->requests);
        $url = $oauth->authorizationUrl('vpndetection-cli', 'http://127.0.0.1/cb', str_repeat('c', 43));
        self::assertStringNotContainsString($rule['apiKey'], $url, 'the authorization URL carried the API key');
        foreach ($stub->requests as $request) {
            $label = "{$request['method']} {$request['path']}";
            foreach ($rule['forbiddenHeaders'] as $name) {
                self::assertArrayNotHasKey($name, $request['headers'], "{$label} carried {$name}");
            }
            foreach ($rule['forbiddenQuery'] as $name) {
                self::assertArrayNotHasKey($name, $request['query'], "{$label} carried the {$name} query");
            }
            $values = implode("\n", array_merge(...array_values($request['headers'])));
            $leaked = str_contains($request['url'], $rule['apiKey'])
                || str_contains($request['body'], $rule['apiKey'])
                || str_contains($values, $rule['apiKey']);
            self::assertFalse($leaked, "{$label} carried the API key");
        }
    }

    // Keyless, because nothing about these operations needs a key. Every call
    // also passes a timeout, so an exact field match proves it stays off the wire.
    public function testEachOperationRequestsItsEndpointWithExactlyItsFormFields(): void
    {
        $stub = new OauthStub([['status' => 200, 'body' => self::EVERY_REQUIRED_MEMBER]]);
        $client = new Client(new Options(baseUrl: self::BASE_URL . '/', httpClient: $stub->client));
        $client->oauth->metadata(['timeout' => 5]);
        self::assertCount(1, $stub->requests);
        self::assertEndpoint($stub->requests[0], self::$corpus['endpoints']['metadata']);
        $path = self::$corpus['endpoints']['metadata']['path'];
        self::assertSame(self::BASE_URL . $path, $stub->requests[0]['url'], 'one trailing slash dropped');

        foreach ([...self::$corpus['forms']['cases'], ...self::$corpus['deferred']['forms']] as $case) {
            $stub = new OauthStub([['status' => 200, 'body' => self::EVERY_REQUIRED_MEMBER]]);
            self::call(self::client($stub), $case['operation'], $case['args'], ['timeout' => 5]);

            self::assertCount(1, $stub->requests, $case['name']);
            $request = $stub->requests[0];
            self::assertEndpoint($request, self::$corpus['endpoints'][$case['endpoint']], $case['name']);
            $type = self::$corpus['forms']['contentType'];
            self::assertStringStartsWith($type, $request['contentType'], $case['name']);
            self::assertSame(
                self::sorted($case['fields']),
                self::sorted(OauthStub::formFields($request['body'])),
                $case['name'],
            );
        }

        $stub = new OauthStub([['status' => 200, 'body' => self::EVERY_REQUIRED_MEMBER]]);
        self::client($stub)->oauth->deviceAuthorization('vpndetection-cli', ['scope' => '', 'resource' => '']);
        $fields = OauthStub::formFields($stub->requests[0]['body']);
        self::assertSame(['client_id' => 'vpndetection-cli'], $fields, 'an empty optional field is left out');
    }

    public function testA2xxDecodesOnPresenceSoAbsentStaysAbsentAndAnEmptyScopePresent(): void
    {
        $operations = ['metadata' => 'metadata', 'deviceAuthorization' => 'deviceAuthorization'];
        $operations['token'] = 'exchangeDeviceCode';
        foreach ($operations as $section => $operation) {
            foreach (self::$corpus['responses'][$section] as $case) {
                $label = "{$section}: {$case['name']}";
                $stub = new OauthStub([$case]);
                $args = ['clientId' => 'vpndetection-cli', 'deviceCode' => 'mo_dc_x'];
                $got = self::call(self::client($stub), $operation, $args);

                foreach ($case['expect']['present'] as $name => $value) {
                    self::assertSame($value, $got->{self::camel($name)}, "{$label}: {$name}");
                }
                foreach ($case['expect']['absent'] as $name) {
                    self::assertNull($got->{self::camel($name)}, "{$label}: {$name} must be ABSENT");
                }
            }
        }
        foreach (self::$corpus['responses']['revoke'] as $case) {
            $stub = new OauthStub([$case]);
            self::client($stub)->oauth->revoke('vpndetection-cli', 'mo_rt_x');
            self::assertCount(1, $stub->requests, "revoke: {$case['name']}");
        }
    }

    public function testA2xxThatLacksARequiredMemberOrDoesNotParseIsTheOrdinaryError(): void
    {
        $cases = [
            'missing access_token' => [
                'status' => 200,
                'body' => ['token_type' => 'Bearer', 'expires_in' => 3600],
            ],
            'expires_in as a string' => [
                'status' => 200,
                'body' => ['access_token' => 'mo_at_x', 'token_type' => 'Bearer', 'expires_in' => '3600'],
            ],
            'not JSON' => ['status' => 200, 'rawBody' => '<html>'],
        ];
        foreach ($cases as $name => $reply) {
            $stub = new OauthStub([$reply]);
            $outcome = self::exchange($stub);
            self::assertCount(1, $stub->requests, "{$name}: an exchange is never retried");
            $want = ['type' => 'client', 'kind' => 'server_error', 'status' => 200];
            self::assertOutcome($outcome, $want, $name);
        }
    }

    // No corpus case: every response there decodes. One member left out per case,
    // since a body missing several at once passes against a decoder that
    // defaults any single one of them.
    public function testAnAnswerMissingAnyOneRequiredMemberIsTheOrdinaryError(): void
    {
        $required = [
            'metadata' => ['issuer', 'authorization_endpoint', 'token_endpoint'],
            'deviceAuthorization' => ['device_code', 'user_code', 'verification_uri', 'expires_in', 'interval'],
            'exchangeDeviceCode' => ['access_token', 'token_type', 'expires_in'],
        ];
        $args = ['clientId' => 'vpndetection-cli', 'deviceCode' => 'mo_dc_x'];
        foreach ($required as $operation => $members) {
            foreach ($members as $member) {
                $body = self::EVERY_REQUIRED_MEMBER;
                unset($body[$member]);
                $stub = new OauthStub([['status' => 200, 'body' => $body]]);
                // No retries: a server error is retryable, and the stub would answer the retry the same.
                $client = new Client(new Options(baseUrl: self::BASE_URL, retries: 0, httpClient: $stub->client));

                $outcome = self::settle(static fn (): mixed => self::call($client, $operation, $args));

                $want = ['type' => 'client', 'kind' => 'server_error', 'status' => 200];
                self::assertOutcome($outcome, $want, "{$operation} without {$member}");
            }
        }
    }

    // Discovery and device authorization take the client's retries, so a 2xx they
    // cannot read is sent again like a 5xx; an exchange spends what it presents and
    // is sent once. Either way it is the ordinary error with the status kept.
    public function testAnUnreadable2xxIsRetriedWhereTheCallTakesTheClientsRetries(): void
    {
        $withoutIssuer = self::EVERY_REQUIRED_MEMBER;
        unset($withoutIssuer['issuer'], $withoutIssuer['device_code'], $withoutIssuer['access_token']);
        $replies = [
            'HTML' => ['status' => 200, 'rawBody' => '<html><body>502 Bad Gateway</body></html>'],
            'empty' => ['status' => 200, 'rawBody' => ''],
            'null' => ['status' => 200, 'rawBody' => 'null'],
            'a list' => ['status' => 200, 'rawBody' => '[]'],
            'an empty object' => ['status' => 200, 'rawBody' => '{}'],
            'cut off' => ['status' => 200, 'rawBody' => '{"issuer": "https://'],
            'a required member missing' => ['status' => 200, 'body' => $withoutIssuer],
        ];
        $sends = ['metadata' => 3, 'deviceAuthorization' => 3, 'exchangeDeviceCode' => 1, 'exchangeRefreshToken' => 1];
        $args = ['clientId' => 'vpndetection-cli', 'deviceCode' => 'mo_dc_x', 'refreshToken' => 'mo_rt_x'];
        foreach ($sends as $operation => $sent) {
            foreach ($replies as $name => $reply) {
                $stub = new OauthStub([$reply]);
                $client = new Client(new Options(baseUrl: self::BASE_URL, retries: 2, httpClient: $stub->client));

                $outcome = self::settle(static fn (): mixed => self::call($client, $operation, $args));

                self::assertCount($sent, $stub->requests, "{$operation}, {$name}: requests");
                $want = ['type' => 'client', 'kind' => 'server_error', 'status' => 200];
                self::assertOutcome($outcome, $want, "{$operation}, {$name}");
            }
        }
    }

    // No corpus case: a deadline already behind the clock leaves a negative
    // remainder, which is never the wait.
    public function testAPollPastItsDeadlineWaitsNothingNeverANegativeTime(): void
    {
        $stub = new OauthStub([['status' => 400, 'body' => ['error' => 'authorization_pending']]]);
        $oauth = self::client($stub)->oauth;
        $stub->installClock($oauth);
        $device = self::device([
            'device_code' => 'mo_dc_poll', 'user_code' => 'BCDF-GHJK',
            'verification_uri' => 'https://app.vpndetection.io/device', 'expires_in' => -3, 'interval' => 1,
        ]);

        $outcome = self::settle(static fn (): mixed => $oauth->pollDeviceToken('vpndetection-cli', $device));

        self::assertSame([0.0], $stub->waits);
        self::assertCount(0, $stub->requests);
        self::assertOutcome($outcome, ['type' => 'expiredToken', 'status' => null], 'expires_in -3');
    }

    // No corpus case: a timer can wake before the clock has moved the whole wait, and the wait
    // that was cut to the deadline must still be the last.
    public function testAWaitThatRanToTheDeadlineEndsThePollThoughTheTimerWokeEarly(): void
    {
        $stub = new OauthStub([['status' => 400, 'body' => ['error' => 'authorization_pending']]]);
        $oauth = self::client($stub)->oauth;
        $clock = 0.0;
        (function () use (&$clock): void {
            $this->now = static function () use (&$clock): float {
                return $clock;
            };
            $this->sleep = static function (float $seconds) use (&$clock): void {
                // A millisecond short of what was asked, and never standing still.
                $clock += max($seconds - 0.001, 0.0008);
            };
        })->call($oauth);
        $device = self::device([
            'device_code' => 'mo_dc_poll', 'user_code' => 'BCDF-GHJK',
            'verification_uri' => 'https://app.vpndetection.io/device', 'expires_in' => 10, 'interval' => 4,
        ]);

        $outcome = self::settle(static fn (): mixed => $oauth->pollDeviceToken('vpndetection-cli', $device));

        self::assertCount(2, $stub->requests, 'a request went out after the last wait');
        self::assertOutcome($outcome, ['type' => 'expiredToken', 'status' => null], 'expires_in 10');
    }

    public function testAFailedAnswerIsAnOauthRefusalOnlyWhenItIsOne(): void
    {
        foreach (self::$corpus['errors']['cases'] as $case) {
            $outcome = self::exchange(new OauthStub([$case]));
            self::assertOutcome($outcome, $case['expect'], $case['name']);
        }
    }

    public function testAnAuthorizationUrlIsBuiltExactlyAsTheCorpusSpellsItWithNoRequest(): void
    {
        foreach (self::$corpus['deferred']['authorizationUrl'] as $case) {
            $stub = new OauthStub([['status' => 200, 'body' => self::EVERY_REQUIRED_MEMBER]]);
            $client = new Client(new Options(baseUrl: $case['baseUrl'], httpClient: $stub->client));
            $options = array_intersect_key($case, ['scope' => true, 'state' => true, 'resource' => true]);

            $url = $client->oauth->authorizationUrl(
                $case['clientId'],
                $case['redirectUri'],
                $case['codeChallenge'],
                $options,
            );

            self::assertSame($case['expect'], $url, $case['name']);
            self::assertSame([], $stub->requests, $case['name']);
        }
    }

    public function testAnAuthorizationUrlLeavesOutAnEmptyOptionAndRefusesAnEmptyValue(): void
    {
        $case = self::$corpus['deferred']['authorizationUrl'][0];
        $oauth = (new Client(new Options(baseUrl: $case['baseUrl'])))->oauth;
        $args = [$case['clientId'], $case['redirectUri'], $case['codeChallenge']];

        $url = $oauth->authorizationUrl(...[...$args, ['scope' => '', 'state' => '', 'resource' => '']]);

        self::assertSame($case['expect'], $url);
        $bad = [
            'empty client_id' => static fn (): mixed => $oauth->authorizationUrl('', $args[1], $args[2]),
            'not UTF-8' => static fn (): mixed => $oauth->authorizationUrl($args[0], $args[1], "\xff"),
            'unknown option' => static fn (): mixed => $oauth->authorizationUrl(...[...$args, ['nonce' => 'x']]),
        ];
        foreach ($bad as $name => $call) {
            self::assertInstanceOf(InvalidArgumentException::class, self::settle($call), $name);
        }
    }

    public function testAPkcePairIsFreshAndItsChallengeIsTheS256One(): void
    {
        $pkce = self::$corpus['deferred']['pkce'];
        $oauth = (new Client(new Options()))->oauth;

        $first = $oauth->createPkce();

        self::assertSame($pkce['challenge'], $oauth->pkceChallenge($pkce['verifier']));
        self::assertMatchesRegularExpression('/' . $pkce['generatedVerifierPattern'] . '/', $first->verifier);
        self::assertSame($oauth->pkceChallenge($first->verifier), $first->challenge);
        self::assertSame($pkce['method'], $first->method);
        self::assertNotSame($first->verifier, $oauth->createPkce()->verifier, 'two pairs share a verifier');
    }

    public function testRegisterPostsExactlyItsJsonBodyAndRefusesAnEmptyUriUnsent(): void
    {
        $register = self::$corpus['register'];
        foreach ($register['bodies']['cases'] as $case) {
            $stub = new OauthStub([['status' => 201, 'body' => self::EVERY_REQUIRED_MEMBER]]);
            $client = new Client(new Options(baseUrl: self::BASE_URL . '///', httpClient: $stub->client));
            $options = ['timeout' => 5.0] + (isset($case['args']['clientName']) ? ['clientName' => $case['args']['clientName']] : []);
            $client->oauth->register($case['args']['redirectUris'], $options);

            self::assertCount(1, $stub->requests, $case['name']);
            $request = $stub->requests[0];
            self::assertEndpoint($request, $register['endpoint'], $case['name']);
            self::assertSame(self::BASE_URL . $register['endpoint']['path'], $request['url'], $case['name']);
            self::assertStringStartsWith($register['contentType'], $request['headers']['content-type'][0] ?? '', $case['name']);
            self::assertSame($case['body'], json_decode($request['body'], true, 512, JSON_THROW_ON_ERROR), $case['name']);
        }
        $refused = [
            ...array_map(static fn (array $case): array => $case['args']['redirectUris'], $register['refusals']['cases']),
            ["http://127.0.0.1/cb\xff"],
            ['a' => 'http://127.0.0.1/cb'],
        ];
        foreach ($refused as $uris) {
            $stub = new OauthStub([['status' => 201, 'body' => self::EVERY_REQUIRED_MEMBER]]);
            $outcome = self::settle(static fn (): mixed => self::client($stub)->oauth->register($uris));
            self::assertInstanceOf(InvalidArgumentException::class, $outcome, json_encode($uris, JSON_INVALID_UTF8_SUBSTITUTE));
            self::assertCount(0, $stub->requests);
        }
    }

    public function testRegisterDecodesOnPresenceAndAnythingUnreadableIsAServerError(): void
    {
        $register = self::$corpus['register'];
        $uris = ['http://127.0.0.1/cb'];
        foreach ($register['responses']['cases'] as $case) {
            $got = self::client(new OauthStub([$case]))->oauth->register($uris);
            foreach ($case['expect']['present'] as $name => $value) {
                self::assertSame($value, $got->{self::camel($name)}, "{$case['name']}: {$name}");
            }
            foreach ($case['expect']['absent'] as $name) {
                self::assertNull($got->{self::camel($name)}, "{$case['name']}: {$name} must be ABSENT");
            }
        }
        foreach ($register['unreadable']['cases'] as $case) {
            $stub = new OauthStub([$case]);
            $client = new Client(new Options(baseUrl: self::BASE_URL, httpClient: $stub->client, retries: 0));
            $outcome = self::settle(static fn (): mixed => $client->oauth->register($uris));
            self::assertOutcome($outcome, ['type' => 'client', 'kind' => 'server_error', 'status' => $case['status']], $case['name']);
            self::assertCount(1, $stub->requests, $case['name']);
        }
        foreach ($register['errors'] as $case) {
            $outcome = self::settle(static fn (): mixed => self::client(new OauthStub([$case]))->oauth->register($uris));
            self::assertOutcome($outcome, $case['expect'], $case['name']);
        }
        foreach ($register['retries'] as $case) {
            $stub = new OauthStub($case['responses']);
            $outcome = self::settle(static fn (): mixed => self::client($stub)->oauth->register($case['args']['redirectUris']));
            self::assertCount($case['expect']['requests'], $stub->requests, "{$case['name']}: requests sent");
            if ($case['expect']['outcome'] === 'ok') {
                self::assertNotInstanceOf(Throwable::class, $outcome, $case['name']);
                continue;
            }
            self::assertOutcome($outcome, ['type' => $case['expect']['outcome']] + $case['expect'], $case['name']);
        }
    }

    public function testOnlyWhatConsumesNothingIsRetriedAndNeverAnOauthRefusal(): void
    {
        foreach ([...self::$corpus['retries']['cases'], ...self::$corpus['deferred']['retries']] as $case) {
            $stub = new OauthStub($case['responses']);
            $outcome = self::settle(static fn (): mixed => self::call(
                self::client($stub),
                $case['operation'],
                $case['args'],
            ));

            self::assertCount($case['expect']['requests'], $stub->requests, "{$case['name']}: requests sent");
            if ($case['expect']['outcome'] === 'ok') {
                self::assertNotInstanceOf(Throwable::class, $outcome, $case['name']);
                continue;
            }
            $want = ['type' => $case['expect']['outcome']] + $case['expect'];
            self::assertOutcome($outcome, $want, $case['name']);
        }
    }

    // Waits are asserted exactly, through the seam that replaces the sleep AND the
    // clock together, so the deadline reads the same time the waits spent.
    public function testPollDeviceTokenWaitsWidensAndEndsAsTheCorpusSays(): void
    {
        foreach (self::$corpus['poll']['cases'] as $case) {
            $stub = new OauthStub($case['responses']);
            $oauth = self::client($stub)->oauth;
            $stub->installClock($oauth);

            $device = self::device($case['device']);
            $outcome = self::settle(static fn (): mixed => $oauth->pollDeviceToken($case['clientId'], $device));

            $name = $case['name'];
            self::assertSame(
                array_map(floatval(...), $case['expect']['waits']),
                $stub->waits,
                "{$name}: waits, in seconds",
            );
            self::assertCount($case['expect']['requests'], $stub->requests, "{$name}: requests sent");
            $form = [
                'client_id' => $case['clientId'],
                'device_code' => $case['device']['device_code'],
                'grant_type' => self::DEVICE_CODE_GRANT,
            ];
            foreach ($stub->requests as $request) {
                self::assertEndpoint($request, self::$corpus['endpoints']['token'], $name);
                self::assertSame($form, self::sorted(OauthStub::formFields($request['body'])), $name);
            }
            if ($case['expect']['outcome'] === 'token') {
                self::assertInstanceOf(TokenResponse::class, $outcome, $name);
                $want = $case['expect']['token']['access_token'] ?? $outcome->accessToken;
                self::assertSame($want, $outcome->accessToken, $name);
                continue;
            }
            self::assertOutcome($outcome, ['type' => $case['expect']['outcome']] + $case['expect'], $name);
        }
    }

    // The seam above proves the schedule; this proves the real wait is one.
    public function testAPollOnTheRealClockWaitsBeforeItsFirstRequest(): void
    {
        $stub = new OauthStub([['status' => 200, 'body' => self::EVERY_REQUIRED_MEMBER]], 1);
        $device = new DeviceAuthorization('mo_dc_x', 'BCDF-GHJK', 'https://app.example.test/device', 900, 1);
        $started = microtime(true);

        self::client($stub)->oauth->pollDeviceToken('vpndetection-cli', $device);

        $elapsed = microtime(true) - $started;
        self::assertCount(1, $stub->requests);
        self::assertGreaterThanOrEqual(0.95, $elapsed, 'the first poll did not wait its interval');
        self::assertLessThan(2.5, $elapsed);
    }

    // The time left is rarely whole seconds here, so a sleep dropping the fraction
    // polls again short of the deadline; only such a poll reaches the approval.
    public function testAPollOnTheRealClockSleepsTheFractionLeftBeforeItsDeadline(): void
    {
        $pending = ['status' => 400, 'body' => ['error' => 'authorization_pending']];
        $stub = new OauthStub([$pending, ['status' => 200, 'body' => self::EVERY_REQUIRED_MEMBER]], 2);
        $device = new DeviceAuthorization('mo_dc_x', 'BCDF-GHJK', 'https://app.example.test/device', 2, 1);
        $started = microtime(true);

        $outcome = self::settle(static fn (): mixed
            => self::client($stub)->oauth->pollDeviceToken('vpndetection-cli', $device));

        $elapsed = microtime(true) - $started;
        self::assertCount(1, $stub->requests, 'polled again before the deadline');
        self::assertOutcome($outcome, ['type' => 'expiredToken', 'status' => null], 'expires_in 2');
        self::assertGreaterThanOrEqual(1.95, $elapsed, 'expired before its deadline');
        self::assertLessThan(3.5, $elapsed);
    }

    public function testASignalDuringAWaitDoesNotEndThePollEarly(): void
    {
        if (!function_exists('pcntl_alarm')) {
            self::markTestSkipped('needs ext-pcntl to raise a signal');
        }
        $stub = new OauthStub([['status' => 400, 'body' => ['error' => 'authorization_pending']]]);
        $device = new DeviceAuthorization('mo_dc_x', 'BCDF-GHJK', 'https://app.example.test/device', 2, 3);
        $async = pcntl_async_signals(true);
        pcntl_signal(SIGALRM, static function (): void {
        });
        $started = microtime(true);
        try {
            pcntl_alarm(1);
            $outcome = self::settle(static fn (): mixed
                => self::client($stub)->oauth->pollDeviceToken('vpndetection-cli', $device));
        } finally {
            pcntl_alarm(0);
            pcntl_signal(SIGALRM, SIG_DFL);
            pcntl_async_signals($async);
        }

        self::assertGreaterThanOrEqual(1.95, microtime(true) - $started, 'expired before its deadline');
        self::assertCount(0, $stub->requests);
        self::assertOutcome($outcome, ['type' => 'expiredToken', 'status' => null], 'expires_in 2');
    }

    // No corpus case: a caller's signal handler runs inside the wait, so the time it takes is part
    // of the wait and is not added to it.
    public function testASignalHandlersOwnTimeIsNotAddedToAPollsWait(): void
    {
        if (!function_exists('pcntl_alarm')) {
            self::markTestSkipped('needs ext-pcntl to raise a signal');
        }
        $stub = new OauthStub([['status' => 400, 'body' => ['error' => 'authorization_pending']]]);
        $device = new DeviceAuthorization('mo_dc_x', 'BCDF-GHJK', 'https://app.example.test/device', 3, 3);
        $async = pcntl_async_signals(true);
        pcntl_signal(SIGALRM, static function (): void {
            usleep(1_500_000);
        });
        $started = microtime(true);
        try {
            pcntl_alarm(1);
            $outcome = self::settle(static fn (): mixed
                => self::client($stub)->oauth->pollDeviceToken('vpndetection-cli', $device));
        } finally {
            pcntl_alarm(0);
            pcntl_signal(SIGALRM, SIG_DFL);
            pcntl_async_signals($async);
        }
        $waited = microtime(true) - $started;

        self::assertGreaterThan(2.9, $waited, 'the code was called expired with time left');
        self::assertLessThan(4.0, $waited, 'the handler\'s own time was added to the wait');
        self::assertCount(0, $stub->requests);
        self::assertOutcome($outcome, ['type' => 'expiredToken', 'status' => null], 'expires_in 3');
    }

    public function testEveryOauthCallTakesAPerCallTimeoutBelowTheClients(): void
    {
        foreach (self::timedCalls() as $name => $call) {
            Origin::assertTimesOut(['stallSeconds' => 5], 3.0, static fn (Client $c): mixed
                => $call($c, ['timeout' => 0.25]), $name);
        }
    }

    public function testTheClientsTimeoutBoundsEveryOauthRequest(): void
    {
        foreach (self::timedCalls() as $name => $call) {
            $untimed = static fn (Client $c): mixed => $call($c, []);
            Origin::assertTimesOut(['trickleMs' => 20], 0.25, $untimed, $name);
        }
    }

    public function testAnOptionOauthCannotUseIsRefusedBeforeAnyRequest(): void
    {
        $stub = new OauthStub([['status' => 200, 'body' => self::EVERY_REQUIRED_MEMBER]]);
        $oauth = self::client($stub)->oauth;
        $calls = [
            'retries' => static fn (): mixed => $oauth->metadata(['retries' => 1]),
            'a scope that is not a string' => static fn (): mixed
                => $oauth->deviceAuthorization('vpndetection-cli', ['scope' => ['account.read']]),
            'a negative timeout' => static fn (): mixed
                => $oauth->revoke('vpndetection-cli', 'mo_rt_x', ['timeout' => -1]),
        ];
        foreach ($calls as $name => $call) {
            self::assertInstanceOf(InvalidArgumentException::class, self::settle($call), $name);
        }
        self::assertSame([], $stub->requests);
    }

    /** @return array<string, callable(Client, array<string, mixed>): mixed> */
    private static function timedCalls(): array
    {
        $device = new DeviceAuthorization('mo_dc_x', 'BCDF-GHJK', 'https://app.example.test/device', 900, 1);
        return [
            'metadata' => static fn (Client $c, array $o): mixed => $c->oauth->metadata($o),
            'register' => static fn (Client $c, array $o): mixed => $c->oauth->register(['http://127.0.0.1/cb'], $o),
            'deviceAuthorization' => static fn (Client $c, array $o): mixed
                => $c->oauth->deviceAuthorization('vpndetection-cli', $o),
            'exchangeDeviceCode' => static fn (Client $c, array $o): mixed
                => $c->oauth->exchangeDeviceCode('vpndetection-cli', 'mo_dc_x', $o),
            'exchangeRefreshToken' => static fn (Client $c, array $o): mixed
                => $c->oauth->exchangeRefreshToken('vpndetection-cli', 'mo_rt_x', $o),
            'revoke' => static fn (Client $c, array $o): mixed
                => $c->oauth->revoke('vpndetection-cli', 'mo_rt_x', $o),
            'pollDeviceToken' => static function (Client $c, array $o) use ($device): mixed {
                (new OauthStub([]))->installClock($c->oauth);
                return $c->oauth->pollDeviceToken('vpndetection-cli', $device, $o);
            },
        ];
    }

    private static function client(OauthStub $stub, ?string $apiKey = null): Client
    {
        return new Client(new Options(apiKey: $apiKey, baseUrl: self::BASE_URL, httpClient: $stub->client));
    }

    /**
     * @param array<string, string> $args
     * @param array<string, mixed> $options
     */
    private static function call(Client $client, string $operation, array $args, array $options = []): mixed
    {
        return match ($operation) {
            'metadata' => $client->oauth->metadata($options),
            'deviceAuthorization' => $client->oauth->deviceAuthorization(
                $args['clientId'],
                array_intersect_key($args, ['scope' => true, 'resource' => true]) + $options,
            ),
            'exchangeDeviceCode' => $client->oauth->exchangeDeviceCode(
                $args['clientId'],
                $args['deviceCode'],
                $options,
            ),
            'exchangeRefreshToken' => $client->oauth->exchangeRefreshToken(
                $args['clientId'],
                $args['refreshToken'],
                $options,
            ),
            'exchangeAuthorizationCode' => $client->oauth->exchangeAuthorizationCode(
                $args['clientId'],
                $args['code'],
                $args['codeVerifier'],
                $args['redirectUri'],
                $options,
            ),
            'revoke' => $client->oauth->revoke($args['clientId'], $args['token'], $options),
        };
    }

    private static function exchange(OauthStub $stub): mixed
    {
        return self::settle(
            static fn (): mixed => self::client($stub)->oauth->exchangeDeviceCode('vpndetection-cli', 'mo_dc_x'),
        );
    }

    /** The call's value, or what it threw. */
    private static function settle(callable $call): mixed
    {
        try {
            return $call();
        } catch (Throwable $e) {
            return $e;
        }
    }

    /** @param array<string, mixed> $wire */
    private static function device(array $wire): DeviceAuthorization
    {
        return new DeviceAuthorization(
            deviceCode: $wire['device_code'],
            userCode: $wire['user_code'],
            verificationUri: $wire['verification_uri'],
            expiresIn: $wire['expires_in'],
            interval: $wire['interval'],
            verificationUriComplete: $wire['verification_uri_complete'] ?? null,
        );
    }

    /**
     * `type` is oauth (the base class exactly), accessDenied, expiredToken, or
     * client: the ordinary error, which is never an OauthException. A null in the
     * corpus is PHP's null.
     *
     * @param array<string, mixed> $want
     */
    private static function assertOutcome(mixed $outcome, array $want, string $label): void
    {
        self::assertInstanceOf(VPNDetectionException::class, $outcome, "{$label}: settled with a value");
        $class = $outcome::class;
        match ($want['type']) {
            'oauth' => self::assertSame(OauthException::class, $class, $label),
            'accessDenied' => self::assertSame(OauthAccessDeniedException::class, $class, $label),
            'expiredToken' => self::assertSame(OauthExpiredTokenException::class, $class, $label),
            'client' => self::assertSame(VPNDetectionException::class, $class, $label),
        };
        if (array_key_exists('errorCode', $want)) {
            self::assertSame($want['errorCode'], $outcome->errorCode, "{$label}: errorCode");
        }
        if (array_key_exists('errorDescription', $want)) {
            $description = $outcome->errorDescription;
            self::assertSame($want['errorDescription'], $description, "{$label}: errorDescription");
        }
        if (array_key_exists('status', $want)) {
            self::assertSame($want['status'], $outcome->status, "{$label}: status");
        }
        if (array_key_exists('kind', $want)) {
            self::assertSame($want['kind'], $outcome->kind->value, "{$label}: kind");
        }
        if (array_key_exists('retryable', $want)) {
            self::assertSame($want['retryable'], $outcome->isRetryable(), "{$label}: retryable");
        }
        if (array_key_exists('message', $want)) {
            self::assertSame($want['message'], $outcome->getMessage(), "{$label}: message");
        }
    }

    /**
     * @param array{method: string, path: string} $request
     * @param array{method: string, path: string} $want
     */
    private static function assertEndpoint(array $request, array $want, string $label = ''): void
    {
        $got = "{$request['method']} {$request['path']}";
        self::assertSame("{$want['method']} {$want['path']}", $got, $label);
    }

    private static function camel(string $wire): string
    {
        return lcfirst(str_replace('_', '', ucwords($wire, '_')));
    }

    /**
     * @param array<string, string> $fields
     * @return array<string, string>
     */
    private static function sorted(array $fields): array
    {
        ksort($fields);
        return $fields;
    }

    public function testARevocationAnsweredByARedirectIsNotDone(): void
    {
        foreach ([301, 302, 304] as $status) {
            $stub = new OauthStub([['status' => $status, 'body' => '']]);
            $client = new Client(new Options(retries: 0, httpClient: $stub->client));
            try {
                $client->oauth->revoke('cid', 'mo_rt_x');
                self::fail("a {$status} signed out");
            } catch (VPNDetectionException $e) {
                self::assertSame(ErrorKind::ServerError, $e->kind);
                self::assertSame($status, $e->status);
            }
        }
        $stub = new OauthStub([['status' => 204, 'body' => '']]);
        (new Client(new Options(retries: 0, httpClient: $stub->client)))->oauth->revoke('cid', 'mo_rt_x');
        self::assertCount(1, $stub->requests);
    }

    public function testAListServedAsAnEmptyObjectIsNoList(): void
    {
        $stub = new OauthStub([['status' => 201, 'body' => ['redirect_uris' => new \stdClass()]
            + self::EVERY_REQUIRED_MEMBER]]);
        $client = new Client(new Options(retries: 0, httpClient: $stub->client));

        $this->expectException(VPNDetectionException::class);
        $client->oauth->register(['http://127.0.0.1/cb']);
    }
}
