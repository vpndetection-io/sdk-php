<?php

declare(strict_types=1);

namespace VPNDetection\Tests;

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Handler\CurlHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Promise\PromiseInterface;
use GuzzleHttp\Psr7\Response;
use GuzzleHttp\Utils;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use VPNDetection\Client;
use VPNDetection\ErrorKind;
use VPNDetection\Options;
use VPNDetection\VPNDetectionException;

/**
 * The dataset download path, against a real HTTP origin rather than a stub: what
 * these methods are for is the 302 and a body too large to hold, and neither
 * question survives a canned response.
 */
final class DownloadTest extends TestCase
{
    private const SMALL = 3;
    private const MIB = 1024 * 1024;

    private ?Origin $origin = null;
    private string $tmp = '';

    protected function setUp(): void
    {
        $this->tmp = sys_get_temp_dir() . '/vpndetection-dl-' . bin2hex(random_bytes(6));
        mkdir($this->tmp);
    }

    protected function tearDown(): void
    {
        $this->origin?->stop();
        foreach ((array) glob($this->tmp . '/*') as $file) {
            unlink((string) $file);
        }
        rmdir($this->tmp);
    }

    public function testDownloadFollowsTheRedirectAndWritesTheFile(): void
    {
        $client = $this->client(['blobBytes' => self::SMALL]);
        $path = $this->tmp . '/cdn_ip_v1.csv.gz';

        $written = $client->database->download('cdn_ip_v1', 'csvgz', $path);

        self::assertSame(self::SMALL, $written);
        self::assertSame('aaa', (string) file_get_contents($path));
        self::assertSame(
            ['/api/v1/database/download', '/blob'],
            array_column($this->origin->requests(), 'path'),
        );
        self::assertFileDoesNotExist($path . '.part', 'the .part file outlived a successful transfer');
    }

    public function testAFormatTheApiDoesNotPublishIsABadRequestWithNothingSent(): void
    {
        $client = $this->client(['blobBytes' => self::SMALL]);
        $path = $this->tmp . '/bad.xml';
        foreach ([
            'checksums' => static fn () => $client->database->checksums('cdn_ip_v1', 'xml'),
            'downloadUrl' => static fn () => $client->database->downloadUrl('cdn_ip_v1', 'xml'),
            'download' => static fn () => $client->database->download('cdn_ip_v1', 'xml', $path),
            'downloadBytes' => static fn () => $client->database->downloadBytes('cdn_ip_v1', 'xml'),
        ] as $name => $call) {
            try {
                $call();
                self::fail("{$name} took a format");
            } catch (VPNDetectionException $e) {
                self::assertSame(ErrorKind::BadRequest, $e->kind, $name);
                self::assertNull($e->status, $name);
                self::assertSame('unknown database format: use csvgz or mmdb', $e->getMessage(), $name);
            }
        }
        self::assertSame([], $this->origin->requests());
        self::assertFileDoesNotExist($path . '.part');
    }

    public function testDownloadWritesIntoAStreamTheCallerOpened(): void
    {
        $client = $this->client(['blobBytes' => self::SMALL]);
        $handle = fopen('php://temp', 'w+b');

        $written = $client->database->download('cdn_ip_v1', 'csvgz', $handle);

        self::assertSame(self::SMALL, $written);
        rewind($handle);
        self::assertSame('aaa', (string) stream_get_contents($handle));
        // A stream the caller opened stays theirs: still open, still theirs to close.
        self::assertIsResource($handle);
        fclose($handle);
    }

    public function testDownloadBytesReturnsTheBytes(): void
    {
        $client = $this->client(['blobBytes' => self::SMALL]);

        self::assertSame('aaa', $client->database->downloadBytes('cdn_ip_v1', 'csvgz'));
    }

    public function testDownloadUrlAsksForTheLiveBuildUnlessGivenOne(): void
    {
        $client = $this->client(['blobBytes' => self::SMALL]);

        $client->database->downloadUrl('cdn_ip_v1', 'csvgz');
        $client->database->downloadUrl('cdn_ip_v1', 'csvgz', '20261105.0t53s5');

        self::assertSame(
            [
                ['id' => 'cdn_ip_v1', 'format' => 'csvgz'],
                ['id' => 'cdn_ip_v1', 'format' => 'csvgz', 'build' => '20261105.0t53s5'],
            ],
            array_column($this->origin->requests(), 'query'),
        );
    }

    public function testATransferAsksForTheBuildItIsGiven(): void
    {
        $client = $this->client(['blobBytes' => self::SMALL]);

        $client->database->download('cdn_ip_v1', 'csvgz', $this->tmp . '/build.csv.gz', '20261105.0t53s5');
        $client->database->downloadBytes('cdn_ip_v1', 'csvgz', build: '20261105.0t53s5');

        $minted = $this->origin->requestsTo('/api/v1/database/download');
        self::assertSame(['20261105.0t53s5', '20261105.0t53s5'], array_column(array_column($minted, 'query'), 'build'));
    }

    // A pruned build is gone for good, so asking again cannot help.
    public function testABuildNoLongerKeptIsABadRequestWithIts410SentOnce(): void
    {
        $client = $this->client(['blobBytes' => self::SMALL], retries: 3);

        try {
            $client->database->downloadBytes('cdn_ip_v1', 'csvgz', '20261029.abc123');
            self::fail('a build no longer kept was downloaded');
        } catch (VPNDetectionException $e) {
            self::assertSame(ErrorKind::BadRequest, $e->kind);
            self::assertSame(410, $e->status);
        }
        self::assertSame(['/api/v1/database/download'], array_column($this->origin->requests(), 'path'));
    }

    public function testABuildThatIsNoBuildNameIsRefusedBeforeAnyRequest(): void
    {
        $client = $this->client(['blobBytes' => self::SMALL]);

        try {
            $client->database->downloadUrl('cdn_ip_v1', 'csvgz', 'latest');
            self::fail('a build that is no build name was sent');
        } catch (InvalidArgumentException) {
        }
        self::assertSame([], $this->origin->requests());
    }

    // `$` also matches before a final newline, so the spec's pattern let "20261105.0t53s5\n" through
    // to the wire as `%0A` (measured on 5.2.1).
    public function testABuildEndingInANewlineIsRefusedBeforeAnyRequest(): void
    {
        $client = $this->client(['blobBytes' => self::SMALL]);

        foreach (['downloadUrl', 'downloadBytes'] as $method) {
            try {
                $client->database->{$method}('cdn_ip_v1', 'csvgz', "20261105.0t53s5\n");
                self::fail("{$method} sent a build that ends in a newline");
            } catch (InvalidArgumentException) {
            }
        }
        try {
            $client->database->download('cdn_ip_v1', 'csvgz', $this->tmp . '/newline.csv.gz', "20261105.0t53s5\n");
            self::fail('download sent a build that ends in a newline');
        } catch (InvalidArgumentException) {
        }
        self::assertSame([], $this->origin->requests());
        self::assertFileDoesNotExist($this->tmp . '/newline.csv.gz');
    }

    // The generated builders are regenerated wholesale, so a `$` that comes back is caught here.
    public function testEveryGeneratedPatternCheckEndsAtTheEndOfTheString(): void
    {
        $checks = 0;
        foreach (glob(__DIR__ . '/../src/Internal/Api/*.php') ?: [] as $file) {
            preg_match_all('~preg_match\("(/\^[^"]*)"~', (string) file_get_contents($file), $found);
            foreach ($found[1] as $pattern) {
                $checks++;
                self::assertStringEndsWith('\\\\z/', $pattern, basename($file) . ' checks ' . $pattern);
            }
        }
        self::assertGreaterThan(0, $checks, 'no generated pattern check was found to guard');
    }

    public function testADestinationThatIsNeitherAPathNorAStreamIsRefusedBeforeAnyRequest(): void
    {
        $client = $this->client(['blobBytes' => self::SMALL]);

        try {
            $client->database->download('cdn_ip_v1', 'csvgz', ['not', 'a', 'destination']);
            self::fail('an unusable destination was accepted');
        } catch (InvalidArgumentException) {
            self::assertSame([], $this->origin->requests(), 'a bad destination must cost no quota');
        }
    }

    // The key authorizes minting the link. The link is presigned and authorizes
    // itself, so forwarding the key would hand a credential to a host that has no
    // business seeing it.
    public function testTheKeyReachesTheApiAndNeverObjectStorage(): void
    {
        $client = $this->client(['blobBytes' => self::SMALL]);

        $client->database->download('cdn_ip_v1', 'csvgz', $this->tmp . '/keys.csv.gz');

        $api = $this->origin->requestsTo('/api/v1/database/download')[0];
        $storage = $this->origin->requestsTo('/blob')[0];
        self::assertStringContainsString('secret-key', $api['headers']['authorization']);
        self::assertSame([], $storage['query'], 'the key must not ride in the storage query string');
        self::assertStringNotContainsString(
            'secret-key',
            json_encode($storage['headers'], JSON_THROW_ON_ERROR),
            'the API key was sent to object storage',
        );
    }

    public function testTheApiAndObjectStorageRequestsBothNameTheSdk(): void
    {
        $client = $this->client(['blobBytes' => self::SMALL]);

        $client->database->download('cdn_ip_v1', 'csvgz', $this->tmp . '/agent.csv.gz');

        $api = $this->origin->requestsTo('/api/v1/database/download')[0];
        $storage = $this->origin->requestsTo('/blob')[0];
        self::assertMatchesRegularExpression('#^vpndetection-php/[^v ]\S* php/#', $api['headers']['user-agent']);
        self::assertSame($api['headers']['user-agent'], $storage['headers']['user-agent']);
    }

    /**
     * The assertion that matters most, and the one a vacuous measurement would
     * pass: `downloadBytes` moving the same body through the same origin has to
     * show the growth `download` does not, or the threshold proves nothing.
     */
    public function testALargeBodyIsStreamedRatherThanHeld(): void
    {
        $size = 32 * self::MIB;
        $client = $this->client(['blobBytes' => $size]);

        $before = memory_get_peak_usage(true);
        $written = $client->database->download('vpn_ip_extended_v1', 'mmdb', $this->tmp . '/big.mmdb');
        $streamed = memory_get_peak_usage(true) - $before;

        $before = memory_get_peak_usage(true);
        $bytes = $client->database->downloadBytes('vpn_ip_extended_v1', 'mmdb');
        $held = memory_get_peak_usage(true) - $before;

        self::assertSame($size, $written, 'the whole body must have been transferred');
        self::assertSame($size, strlen($bytes));
        self::assertLessThan(8 * self::MIB, $streamed, 'download held ' . $streamed . ' bytes of a 32 MiB body');
        self::assertGreaterThanOrEqual($size, $held, 'the measurement cannot see a buffered body at all');
    }

    public function testObjectStorageRefusingTheLinkIsATypedError(): void
    {
        $client = $this->client(['storageStatus' => 403], retries: 0);

        try {
            $client->database->downloadBytes('cdn_ip_v1', 'csvgz');
            self::fail('a refused link was not reported');
        } catch (VPNDetectionException $e) {
            self::assertSame(ErrorKind::Forbidden, $e->kind);
            self::assertFalse($e->isRetryable());
            self::assertStringContainsString('object storage', $e->getMessage());
            // Reading it would mean holding an error page of no bounded size.
            self::assertStringNotContainsString('AccessDenied', $e->getMessage());
        }
    }

    // A truncated file that looks complete is worse than no file: the next run
    // reads it as a whole dataset. PHP sees a dropped transfer as a plain EOF, so
    // this only fails if the declared length is checked against what arrived.
    public function testATransferThatDiesPartWayLeavesNothingAtTheDestination(): void
    {
        $client = $this->client(['blobBytes' => 4 * self::MIB, 'dieAfterBytes' => self::MIB], retries: 2);
        $path = $this->tmp . '/half-a-dataset.csv.gz';

        try {
            $client->database->download('cdn_ip_v1', 'csvgz', $path);
            self::fail('a truncated transfer was reported as a whole one');
        } catch (VPNDetectionException $e) {
            self::assertSame(ErrorKind::Network, $e->kind);
        }

        self::assertFileDoesNotExist($path);
        self::assertFileDoesNotExist($path . '.part');
        // Retries are budgeted for the HEADER phase only. Repeating a transfer
        // whose bytes already reached the destination would append a second copy
        // to the first, and a doubled file passes every length check there is.
        self::assertCount(1, $this->origin->requestsTo('/blob'), 'a half-written body was fetched twice');
    }

    // Guzzle from 8.3.0 raises the short body itself, from the stream, and that
    // must surface as the same network error rather than its RuntimeException.
    public function testDownloadBytesOfATransferThatDiesPartWayIsANetworkError(): void
    {
        $client = $this->client(['blobBytes' => 4 * self::MIB, 'dieAfterBytes' => self::MIB], retries: 2);

        try {
            $client->database->downloadBytes('cdn_ip_v1', 'csvgz');
            self::fail('a truncated transfer was returned as a whole one');
        } catch (VPNDetectionException $e) {
            self::assertSame(ErrorKind::Network, $e->kind);
            self::assertSame(200, $e->status);
        }
        self::assertCount(1, $this->origin->requestsTo('/blob'), 'a half-read body was fetched twice');
    }

    // The other side of that rule: object storage failing before any byte of the
    // body is retried like any 5xx, and the file holds one copy.
    public function testAStorage5xxBeforeTheBodyIsRetriedWithoutDoublingTheFile(): void
    {
        $client = $this->client(['blobBytes' => self::SMALL, 'failFirst' => 1], retries: 2);
        $path = $this->tmp . '/retried.csv.gz';

        $written = $client->database->download('cdn_ip_v1', 'csvgz', $path);

        self::assertCount(2, $this->origin->requestsTo('/blob'), 'the 503 was not retried');
        self::assertSame(self::SMALL, $written);
        self::assertSame('aaa', (string) file_get_contents($path));
    }

    // Guzzle 7 names the whole URL it could not reach, where Guzzle 8 already cuts the query, so
    // the handler here writes the message either way. The query is what authorizes the file.
    public function testAFailedDownloadsErrorNeverHoldsTheSignedLinksQuery(): void
    {
        $recorded = ini_set('zend.exception_ignore_args', '0');
        // PSR-7 leaves `'` and `)` as they are in a query, so the cut must not stop at one.
        $query = "disposition=attachment;filename=o'a(1).gz&X-Amz-Signature=5ignature";
        foreach ([
            "Connection refused for URI https://storage.example.test/blob?{$query}",
            "cURL error 7: Failed to connect (see https://curl.se/e.html) for https://storage.example.test/blob?{$query}",
            "Error creating resource: fopen(http://127.0.0.1:1/blob?{$query}): Failed to open stream",
        ] as $said) {
            $handler = static function (RequestInterface $request) use ($query, $said): PromiseInterface {
                if ($request->getUri()->getHost() !== 'storage.example.test') {
                    $link = "https://storage.example.test/blob?{$query}";
                    return Create::promiseFor(new Response(302, ['Location' => $link]));
                }
                return Create::rejectionFor(new ConnectException($said, $request));
            };
            $client = new Client(new Options(
                httpClient: new GuzzleClient(['handler' => HandlerStack::create($handler)]),
                retries: 0,
            ));
            $destination = sys_get_temp_dir() . '/vpndetection-link-' . bin2hex(random_bytes(6));
            foreach ([
                'download' => static fn (): int => $client->database->download('cdn_ip_v1', 'csvgz', $destination),
                'downloadBytes' => static fn (): string => $client->database->downloadBytes('cdn_ip_v1', 'csvgz'),
            ] as $call => $run) {
                try {
                    $run();
                    self::fail("{$call} returned");
                } catch (VPNDetectionException $e) {
                    self::assertSame(ErrorKind::Network, $e->kind, $call);
                    self::assertStringNotContainsString('5ignature', (string) $e, "{$call}: {$said}");
                    self::assertStringContainsString('/blob', $e->getMessage(), $call);
                    self::assertStringNotContainsString('.gz', $e->getMessage(), "{$call}: {$said}");
                    foreach ($e->getTrace() as $frame) {
                        foreach ($frame['args'] ?? [] as $arg) {
                            self::assertNotInstanceOf(ConnectException::class, $arg, $call);
                            self::assertFalse(
                                $arg instanceof VPNDetectionException && str_contains((string) $arg, '5ignature'),
                                "{$call}: a trace argument holds the link",
                            );
                        }
                    }
                }
            }
        }
        ini_set('zend.exception_ignore_args', (string) $recorded);
    }

    // Guzzle 7 can only bound each gap in the body as well, so it is left to PHP's own idle limit.
    public function testStorageThatNeverAnswersEndsADownloadAtTheClientsTimeout(): void
    {
        if (ClientInterface::MAJOR_VERSION < 8) {
            self::markTestSkipped('Guzzle 7 has no bound on the wait for headers alone');
        }
        $this->origin = new Origin(['silentSeconds' => 8]);
        $client = new Client(new Options(baseUrl: $this->origin->baseUrl, retries: 0, timeout: 0.5));
        $started = microtime(true);
        try {
            $client->database->downloadBytes('cdn_ip_v1', 'csvgz');
            self::fail('a download from storage that never answers returned');
        } catch (VPNDetectionException $e) {
            self::assertSame(ErrorKind::Network, $e->kind);
        }
        self::assertLessThan(4.0, microtime(true) - $started, 'waited past the client\'s timeout');
        self::assertCount(1, $this->origin->requestsTo('/blob'));
    }

    public function testTheClientsTimeoutNeverBoundsABodyUnderWay(): void
    {
        $this->origin = new Origin(['lateBodyMs' => 1500]);
        $client = new Client(new Options(baseUrl: $this->origin->baseUrl, retries: 0, timeout: 0.5));

        self::assertSame('aaa', $client->database->downloadBytes('cdn_ip_v1', 'csvgz'));
    }

    // Such a handler may read `timeout` as a bound on the whole transfer, so it is not given one.
    public function testAnAppsOwnDefaultHandlerIsNeverGivenABoundOnTheTransfer(): void
    {
        if (!method_exists(Utils::class, 'setDefaultHandlerFactory')) {
            self::markTestSkipped('this Guzzle has no default handler to replace');
        }
        Utils::setDefaultHandlerFactory(static fn (): callable => new CurlHandler());
        try {
            $this->origin = new Origin(['lateBodyMs' => 1500]);
            $client = new Client(new Options(baseUrl: $this->origin->baseUrl, retries: 0, timeout: 0.5));

            self::assertSame('aaa', $client->database->downloadBytes('cdn_ip_v1', 'csvgz'));
        } finally {
            Utils::setDefaultHandlerFactory(null);
        }
    }

    /** @param array{blobBytes?: int, storageStatus?: int, dieAfterBytes?: int, failFirst?: int} $options */
    private function client(array $options, int $retries = 2): Client
    {
        $this->origin = new Origin($options);
        return new Client(new Options(
            apiKey: 'secret-key',
            baseUrl: $this->origin->baseUrl,
            retries: $retries,
        ));
    }
}
