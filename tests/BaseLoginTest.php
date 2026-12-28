<?php

declare(strict_types=1);

namespace VPNDetection\Tests;

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Handler\CurlHandler;
use GuzzleHttp\Handler\StreamHandler;
use GuzzleHttp\HandlerStack;
use VPNDetection\Client;
use VPNDetection\VPNDetectionException;
use VPNDetection\Options;
use PHPUnit\Framework\TestCase;
use RuntimeException;

/**
 * A base URL holding a login (`https://user:pass@gateway`) beside an API key: the key is what every
 * API request carries, and without a key the login goes as Basic. Over a raw socket, since a server
 * that folds two `Authorization` lines into one would hide the second.
 */
final class BaseLoginTest extends TestCase
{
    public function testTheKeyIsTheOneAuthorizationBesideALoginInTheBaseUrl(): void
    {
        $sent = ['vpnd_test_key' => 'Bearer vpnd_test_key', '' => 'Basic ' . base64_encode('user:pass')];
        $handlers = ['default' => null, 'curl' => CurlHandler::class, 'stream' => StreamHandler::class];
        foreach ($sent as $key => $want) {
            foreach ($handlers as $name => $handler) {
                if ($handler === CurlHandler::class && !extension_loaded('curl')) {
                    continue;
                }
                $seen = self::authorizations((string) $key, $handler === null ? null : new $handler());

                self::assertSame(
                    ['GET /9.9.9.9', 'POST /batch', 'GET /api/v1/database/list', 'GET /api/v1/database/download'],
                    array_column($seen, 0),
                    $name,
                );
                foreach ($seen as [$request, $authorization]) {
                    self::assertSame([$want], $authorization, "{$name}: {$request}");
                }
            }
        }
    }

    /** @return list<array{0: string, 1: list<string>}> Each request and its `Authorization` values. */
    private static function authorizations(string $key, ?callable $handler): array
    {
        $log = (string) tempnam(sys_get_temp_dir(), 'vpndetection-login-');
        $pipes = [];
        $server = proc_open(
            [PHP_BINARY, '-n', __DIR__ . '/fixtures/heads.php', $log],
            [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']],
            $pipes,
        );
        if ($server === false) {
            throw new RuntimeException('could not start the server');
        }
        try {
            $address = trim((string) fgets($pipes[1]));
            $client = new Client(new Options(
                apiKey: $key,
                baseUrl: "http://user:pass@{$address}",
                retries: 0,
                timeout: 5,
                httpClient: $handler === null ? null : new GuzzleClient(['handler' => HandlerStack::create($handler)]),
            ));
            foreach ([
                static fn () => $client->lookup('9.9.9.9'),
                static fn () => $client->lookupBatch(['9.9.9.9', '8.8.4.4']),
                static fn () => $client->database->list(),
                static fn () => $client->database->downloadUrl('bogon_ip_v1', 'csvgz'),
            ] as $call) {
                try {
                    $call();
                } catch (VPNDetectionException) {
                    // The server answers 404: only what was sent matters.
                }
            }
        } finally {
            proc_terminate($server);
            proc_close($server);
        }
        $lines = file($log, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
        unlink($log);
        return array_map(static fn (string $line): array => json_decode($line, true), $lines);
    }
}
