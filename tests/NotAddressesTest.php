<?php

declare(strict_types=1);

namespace VPNDetection\Tests;

use PHPUnit\Framework\TestCase;
use VPNDetection\Client;
use VPNDetection\ErrorKind;
use VPNDetection\Middleware\Core;
use VPNDetection\Middleware\Options as MwOptions;
use VPNDetection\Options;
use VPNDetection\VPNDetectionException;

/** The corpus's `notAddresses`: text that is no IP address is refused before anything is sent. */
final class NotAddressesTest extends TestCase
{
    /** @var array<string, mixed> */
    private static array $data;

    public static function setUpBeforeClass(): void
    {
        self::$data = json_decode(
            (string) file_get_contents(__DIR__ . '/../testdata/testdata.json'),
            true,
            512,
            JSON_THROW_ON_ERROR,
        );
    }

    public function testTextThatIsNoAddressIsRefusedWithNothingSent(): void
    {
        $section = self::$data['notAddresses'];
        $expect = $section['expect'];
        self::assertNotEmpty($section['texts']);
        $wrong = [];
        foreach ([...$section['texts'], "8.8.8.8\0", "::1\n", 'fe80::1%', 'myip%eth0'] as $text) {
            $stub = new Stub(array_fill_keys(['/' . $text, '/' . rawurlencode($text)], Stub::ok(['ip' => '1.1.1.1'])));
            $client = new Client(new Options(httpClient: $stub->client, retries: 0));
            foreach ([[], ['userAgent' => 'Googlebot/2.1']] as $options) {
                try {
                    $client->lookup($text, $options);
                    $wrong[] = 'answered ' . json_encode($text);
                } catch (VPNDetectionException $e) {
                    $got = [$e->kind->value, $e->isRetryable(), $e->status, $e->getMessage()];
                    if ($got !== [$expect['kind'], $expect['retryable'], null, $expect['message']]) {
                        $wrong[] = json_encode($text) . ' raised ' . json_encode($got);
                    }
                }
            }
            if (count($stub->calls) !== $expect['requests']) {
                $wrong[] = 'sent ' . json_encode($text);
            }
        }
        self::assertSame([], $wrong);
    }

    public function testAZonedPublicAddressIsStillSentAndABatchStillSendsWhatItIsGiven(): void
    {
        $stub = new Stub([
            '/2606:4700:4700::1111%eth0' => Stub::ok(['ip' => '2606:4700:4700::1111']),
            '/batch' => Stub::ok([
                'results' => new \stdClass(),
                'errors' => ['myip' => ['status' => 400, 'error' => 'not a valid IP address']],
            ]),
        ]);
        $client = new Client(new Options(httpClient: $stub->client, retries: 0));

        self::assertSame('2606:4700:4700::1111', $client->lookup('2606:4700:4700::1111%eth0')->ip);
        self::assertTrue($client->lookup('fe80::1%eth0')->isBogon);
        $got = $client->lookupBatch(['myip']);

        self::assertCount(2, $stub->requests);
        self::assertSame(['ips' => ['myip']], json_decode((string) $stub->requests[1]->getBody(), true));
        self::assertInstanceOf(VPNDetectionException::class, $got['myip']);
        self::assertSame(ErrorKind::BadRequest, $got['myip']->kind);
    }

    public function testAMiddlewareFailsOpenOnASelectorsJunkTextWithNothingSent(): void
    {
        foreach ([false, true] as $failClosed) {
            foreach (['myip', 'batch', 'example.com'] as $text) {
                $stub = new Stub();
                $core = new Core(
                    new MwOptions(
                        client: new Client(new Options(httpClient: $stub->client, retries: 0)),
                        blockCondition: ['isVpn' => true],
                        failClosed: $failClosed,
                        allowBots: true,
                    ),
                    static fn (): string => $text,
                );

                $lookup = $core->evaluate(null, 'Googlebot/2.1');

                self::assertSame($failClosed, $lookup?->blocked, $text);
                self::assertSame(ErrorKind::BadRequest, $lookup->error?->kind, $text);
                self::assertNull($lookup->error->status, $text);
                self::assertFalse($lookup->agentWithheld, $text);
                self::assertSame([], $stub->calls, $text);
            }
        }
    }
}
