<?php

declare(strict_types=1);

namespace VPNDetection\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use VPNDetection\Client;
use VPNDetection\Middleware\Core;
use VPNDetection\Middleware\Options as MwOptions;
use VPNDetection\Options;

/**
 * A base URL no request can be sent to is refused as the client is built: left to fail each call,
 * it let every visitor through a middleware. One that works is still taken.
 */
final class BaseUrlTest extends TestCase
{
    private const UNUSABLE = [
        'https://gateway.example.test:99999',
        'https://gateway.example.test:abc',
        'https://[x',
        ' http://127.0.0.1:8080',
        "http://127.0.0.1:8080\n",
        'api.vpndetection.io',
        '127.0.0.1',
        '/relative',
        'http://',
        'ftp://gateway.example.test',
        '',
        // Guzzle 7 parses these hosts and then refuses to send to them.
        'http://%zz',
        'https://gateway.example.test ',
        'https://bücher.example',
    ];

    public function testABaseUrlNoRequestCanBeSentToIsRefusedWhenBuilt(): void
    {
        foreach (self::UNUSABLE as $baseUrl) {
            foreach ([
                'client' => static fn () => new Client(new Options(baseUrl: $baseUrl)),
                'middleware core' => static fn () => new Core(
                    new MwOptions(apiKey: 'k', baseUrl: $baseUrl),
                    static fn (): string => '9.9.9.9',
                ),
            ] as $name => $build) {
                try {
                    $build();
                    self::fail("{$name} took " . json_encode($baseUrl));
                } catch (InvalidArgumentException $e) {
                    self::assertSame('baseUrl is not an http or https URL with a host', $e->getMessage());
                    self::assertNull($e->getPrevious());
                }
            }
        }
    }

    public function testNoBaseUrlGivenToTheMiddlewareIsTheDefault(): void
    {
        $core = new Core(new MwOptions(apiKey: 'k', baseUrl: null), static fn (): string => '9.9.9.9');

        self::assertFalse($core->blocking());
    }

    // Guzzle sends these over http, with no scheme or with another spelling of it.
    public function testABaseUrlGuzzleCanSendIsStillUsed(): void
    {
        $origin = new Origin(['blobBytes' => 3]);
        $authority = substr($origin->baseUrl, strlen('http://'));
        $port = substr($authority, strrpos($authority, ':') + 1);
        try {
            foreach ([
                $authority,
                "localhost:{$port}",
                "//{$authority}",
                "HTTP://{$authority}/",
                "http://user:pass@{$authority}",
            ] as $baseUrl) {
                $client = new Client(new Options(baseUrl: $baseUrl, retries: 0, timeout: 5));
                // The origin builds the link from the host it was asked as.
                self::assertStringEndsWith(":{$port}/blob", $client->database->downloadUrl('cdn_ip_v1', 'csvgz'));
            }
        } finally {
            $origin->stop();
        }
    }

    // A caller's own HTTP client may resolve a relative one, so only one that is no URL is refused.
    public function testACallersOwnHttpClientMayResolveARelativeBaseUrl(): void
    {
        $stub = new Stub(['/prefix/9.9.9.9' => Stub::ok(['ip' => '9.9.9.9'])]);
        $client = new Client(new Options(baseUrl: '/prefix', httpClient: $stub->client));

        self::assertSame('9.9.9.9', $client->lookup('9.9.9.9')->ip);

        $this->expectException(InvalidArgumentException::class);
        new Client(new Options(baseUrl: 'https://gateway.example.test:99999', httpClient: $stub->client));
    }
}
