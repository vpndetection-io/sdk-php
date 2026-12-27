<?php

declare(strict_types=1);

namespace VPNDetection\Tests;

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Promise\PromiseInterface;
use GuzzleHttp\Psr7\Response;
use VPNDetection\Client;
use VPNDetection\VPNDetectionException;
use VPNDetection\Options;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;

/**
 * What a failed download's error says and records: never the signed link, whose query authorizes the
 * file. A stack trace records arguments here, as it does wherever `zend.exception_ignore_args` is off.
 */
final class SignedLinkTest extends TestCase
{
    private const SECRETS = ['k3y-secret', 'l0gin-secret', 's1gnature'];

    private string $recorded = '';

    protected function setUp(): void
    {
        $this->recorded = (string) ini_set('zend.exception_ignore_args', '0');
    }

    protected function tearDown(): void
    {
        ini_set('zend.exception_ignore_args', $this->recorded);
    }

    // Both majors' messages, and links neither can fetch: whatever fails, nothing says the query.
    public function testAFailedDownloadsErrorNeverHoldsTheSignedLink(): void
    {
        // PSR-7 leaves `'` and `)` as they are in a query, so the cut must not stop at one.
        $query = "disposition=attachment;filename=o'a(1).gz&X-Amz-Signature=s1gnature";
        $storage = "https://storage.example.test/blob?{$query}";
        foreach ([
            'refused' => [$storage, "Connection refused for URI {$storage}"],
            'curl' => [$storage, "cURL error 7: Failed to connect (see https://curl.se/e.html) for {$storage}"],
            'stream' => [$storage, "Error creating resource: fopen({$storage}): Failed to open stream"],
            'a login' => ["https://u:l0gin-secret@storage.example.test/blob?{$query}", null],
            'a port past 65535' => ["http://127.0.0.1:99999/blob?{$query}", null],
            'a bad host' => ["http://[x/blob?{$query}", null],
            'no host' => ["http:///blob?{$query}", null],
            'relative' => ["/blob?{$query}", null],
            'another scheme' => ["ftp://storage.example.test/blob?{$query}", null],
        ] as $why => [$link, $said]) {
            $handler = static function (RequestInterface $request) use ($link, $said): PromiseInterface {
                if (str_ends_with($request->getUri()->getPath(), '/database/download')) {
                    return Create::promiseFor(new Response(302, ['Location' => $link]));
                }
                return Create::rejectionFor(new ConnectException(
                    $said ?? 'failed for ' . $request->getUri(),
                    $request,
                ));
            };
            $client = new Client(new Options(
                httpClient: new GuzzleClient(['handler' => HandlerStack::create($handler)]),
                retries: 0,
            ));
            $destination = sys_get_temp_dir() . '/vpndetection-link-' . bin2hex(random_bytes(6));
            foreach ([
                'download' => static fn () => $client->database->download('bogon_ip_v1', 'csvgz', $destination),
                'downloadBytes' => static fn () => $client->database->downloadBytes('bogon_ip_v1', 'csvgz'),
            ] as $name => $call) {
                $e = self::failure($call);
                self::assertHidden("{$why}, {$name}", self::dumps($e) + ['(string)' => (string) $e]);
                self::assertNull($e->getPrevious(), "{$why}, {$name}");
                self::assertStringNotContainsString('.gz', $e->getMessage(), "{$why}, {$name}");
            }
        }
    }

    // The real transports of whichever Guzzle is installed, over a socket: the request, its link and
    // the stream all reach the trace of a failure here, as no stub's do.
    public function testARealDownloadThatFailsNamesNoLink(): void
    {
        foreach ([
            'storage refuses' => ['storageStatus' => 403],
            'the body is cut short' => ['dieAfterBytes' => 3, 'blobBytes' => 100],
        ] as $why => $behavior) {
            $origin = new Origin($behavior);
            $client = new Client(new Options(apiKey: 'k3y-secret', baseUrl: $origin->baseUrl, retries: 0));
            try {
                $e = self::failure(static fn () => $client->database->downloadBytes('bogon_ip_v1', 'csvgz'));
            } finally {
                $origin->stop();
            }
            $dumps = self::dumps($e) + ['(string)' => (string) $e];
            foreach ($dumps as $form => $text) {
                self::assertStringNotContainsString('/blob', $text, "{$why}: {$form}");
                self::assertStringNotContainsString('k3y-secret', $text, "{$why}: {$form}");
            }
        }
    }

    // Sensitive, so the trace holds nothing of this test's own: its closures carry the stub, and with
    // it the very text each assertion looks for.
    private static function failure(#[\SensitiveParameter] callable $call): VPNDetectionException
    {
        try {
            $call();
        } catch (VPNDetectionException $e) {
            return $e;
        }
        self::fail('the call did not fail');
    }

    /** @return array<string, string> */
    private static function dumps(mixed $value): array
    {
        ob_start();
        var_dump($value);
        $dumped = (string) ob_get_clean();
        return ['var_dump' => $dumped, 'print_r' => print_r($value, true)];
    }

    /** @param array<string, string> $forms */
    private static function assertHidden(string $what, array $forms): void
    {
        $shown = [];
        foreach ($forms as $form => $text) {
            foreach (self::SECRETS as $secret) {
                if (str_contains($text, $secret)) {
                    $shown[] = "{$form}: {$secret}";
                }
            }
        }
        self::assertSame([], $shown, $what);
    }
}
