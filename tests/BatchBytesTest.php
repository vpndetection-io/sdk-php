<?php

declare(strict_types=1);

namespace VPNDetection\Tests;

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Promise\PromiseInterface;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use VPNDetection\Client;
use VPNDetection\ErrorKind;
use VPNDetection\Options;
use VPNDetection\Result;
use VPNDetection\VPNDetectionException;

/**
 * POST /batch reads at most 3 MB of body and refuses a longer one whole, with a 413. Cut by count
 * alone, a few hundred very long junk lines failed every address sent with them.
 */
final class BatchBytesTest extends TestCase
{
    private const LIMIT = 3_145_728;

    /** @var list<int> The bytes of each body sent. */
    private array $sizes = [];

    public function testVeryLongLinesNeverFailTheAddressesSentWithThem(): void
    {
        $good = self::addresses(600);
        $junk = array_map(static fn (int $i): string => str_pad("line {$i} ", 9000, 'x'), range(1, 400));

        $got = $this->client()->lookupBatch([...array_slice($good, 0, 300), ...$junk, ...array_slice($good, 300)]);

        self::assertCount(1000, $got);
        foreach ($good as $ip) {
            self::assertInstanceOf(Result::class, $got[$ip], $ip);
        }
        foreach ($junk as $line) {
            self::assertSame(400, $got[$line]->status, 'a junk line that fits is the API\'s to refuse');
        }
        self::assertWithinTheLimit();
    }

    public function testALineTooLongToFitAloneIsSentAloneAndCarriesItsOwnError(): void
    {
        $long = str_repeat('x', 3_200_000);

        $got = $this->client()->lookupBatch(['9.9.9.9', $long, '8.8.4.4']);

        self::assertSame(['9.9.9.9', $long, '8.8.4.4'], array_keys($got));
        self::assertInstanceOf(Result::class, $got['9.9.9.9']);
        self::assertInstanceOf(Result::class, $got['8.8.4.4']);
        self::assertInstanceOf(VPNDetectionException::class, $got[$long]);
        self::assertSame([ErrorKind::BadRequest, 413], [$got[$long]->kind, $got[$long]->status]);
        $alone = array_values(array_filter($this->sizes, static fn (int $size): bool => $size > self::LIMIT));
        self::assertSame([strlen('{"ips":[""]}') + 3_200_000], $alone, 'only the long line is past the limit');
    }

    // What is sent is JSON: an agent's `é` takes six bytes and its `/` two, and a byte that is no
    // UTF-8 goes as the six of U+FFFD.
    public function testUserAgentsAreCountedAsTheyAreSent(): void
    {
        foreach (['é' => 'é', 'a slash' => '/', 'no UTF-8' => "\xFF", 'a quote' => '"'] as $name => $piece) {
            $this->sizes = [];
            $ips = self::addresses(300);
            $agents = array_fill_keys($ips, str_repeat($piece, 6000));

            $got = $this->client()->lookupBatch($ips, ['userAgents' => $agents]);

            foreach ($ips as $ip) {
                self::assertInstanceOf(Result::class, $got[$ip], "{$name}: {$ip}");
            }
            self::assertWithinTheLimit($name);
        }
    }

    public function testABatchIsCutByBytesOnlyNearTheLimit(): void
    {
        $line = static fn (int $i, int $length): string => str_pad("{$i} ", $length, 'x');
        $lines = array_map(static fn (int $i): string => $line($i, 5000), range(1, 628));

        $this->client()->lookupBatch($lines);
        self::assertSame([3_141_893], $this->sizes, 'a body within the limit is one request');

        // A last line that would take the one body a byte past the limit.
        $this->sizes = [];
        $this->client()->lookupBatch([...$lines, $line(629, self::LIMIT + 1 - 3_141_893 - strlen(',""'))]);
        self::assertCount(2, $this->sizes);
        self::assertWithinTheLimit();
    }

    /** @return list<string> */
    private static function addresses(int $count): array
    {
        return array_map(static fn (int $i): string => sprintf('9.%d.%d.1', $i >> 8, $i & 255), range(0, $count - 1));
    }

    private function assertWithinTheLimit(string $name = ''): void
    {
        self::assertGreaterThan(1, count($this->sizes), $name);
        self::assertLessThanOrEqual(self::LIMIT, max($this->sizes), $name);
    }

    // The API's part: a body past the limit is refused whole, and one within it answered per address.
    private function client(): Client
    {
        $handler = function (RequestInterface $request): PromiseInterface {
            $body = (string) $request->getBody();
            $this->sizes[] = strlen($body);
            if (strlen($body) > self::LIMIT) {
                return Create::promiseFor(new Response(413, [], '{"error":"request body too large"}'));
            }
            $results = [];
            $errors = [];
            foreach (json_decode($body, true)['ips'] as $ip) {
                if (filter_var($ip, FILTER_VALIDATE_IP) !== false) {
                    $results[$ip] = ['ip' => $ip, 'is_vpn' => false];
                } else {
                    $errors[$ip] = ['status' => 400, 'error' => 'not a valid IP address'];
                }
            }
            return Create::promiseFor(new Response(200, [], (string) json_encode(
                ['results' => (object) $results, 'errors' => (object) $errors],
            )));
        };
        return new Client(new Options(
            httpClient: new GuzzleClient(['handler' => HandlerStack::create($handler)]),
            retries: 0,
            cache: false,
        ));
    }
}
