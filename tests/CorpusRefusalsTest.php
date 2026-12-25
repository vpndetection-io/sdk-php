<?php

declare(strict_types=1);

namespace VPNDetection\Tests;

use PHPUnit\Framework\TestCase;
use VPNDetection\Client;
use VPNDetection\Options;
use VPNDetection\Result;
use VPNDetection\VPNDetectionException;

/** The corpus's `retryAfter` and `unreadable`, each served by a real local origin. */
final class CorpusRefusalsTest extends TestCase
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

    public function testARetryAfterIsReadAsTheCorpusSays(): void
    {
        $section = self::$data['retryAfter'];
        self::assertNotEmpty($section['cases']);
        $origin = new Origin(['answers' => array_map(
            static fn (array $case): array => [
                'status' => $section['status'],
                'headers' => ['Retry-After: ' . $case['value']],
                'body' => json_encode($section['body']),
            ],
            $section['cases'],
        )]);

        $wrong = [];
        try {
            foreach ($section['cases'] as $i => $case) {
                $want = $case['expect'] === 'quota' ? ['quota_exceeded', 1] : ['rate_limited', 2];
                $started = microtime(true);
                $error = self::refusal(self::client($origin, $i));
                $got = [$error?->kind->value, count($origin->requestsTo("/answer/{$i}/8.8.8.8"))];
                if ($got !== $want) {
                    $wrong[] = "retryAfter/{$case['value']}: " . json_encode($got) . ', want ' . json_encode($want);
                }
                if (microtime(true) - $started > 5.0) {
                    $wrong[] = "retryAfter/{$case['value']}: waited";
                }
            }
        } finally {
            $origin->stop();
        }
        self::assertSame([], $wrong);
    }

    public function testAnAnswerThatCannotBeReadIsARetriedServerError(): void
    {
        $section = self::$data['unreadable'];
        self::assertNotEmpty($section['controls']);
        self::assertNotEmpty($section['cases']);
        $all = [...$section['controls'], ...$section['cases']];
        $origin = new Origin(['answers' => array_map(
            static fn (array $case): array => ['status' => $section['status'], 'headers' => [], 'body' => $case['text']],
            $all,
        )]);

        $wrong = [];
        try {
            foreach ($all as $i => $case) {
                $control = $i < count($section['controls']);
                $error = self::refusal(self::client($origin, $i));
                $sent = count($origin->requestsTo("/answer/{$i}/8.8.8.8"));
                if ($control) {
                    if ($error !== null || $sent !== 1) {
                        $wrong[] = "unreadable/{$case['name']}: a control did not answer";
                    }
                    continue;
                }
                if ($error === null) {
                    $wrong[] = "unreadable/{$case['name']}: answered, want server_error";
                    continue;
                }
                $got = [$error->kind->value, $error->isRetryable(), $error->status, $sent];
                $want = [$section['expect']['kind'], $section['expect']['retryable'], $section['status'], 2];
                if ($got !== $want) {
                    $wrong[] = "unreadable/{$case['name']}: " . json_encode($got);
                }
            }
        } finally {
            $origin->stop();
        }
        self::assertSame([], $wrong);
    }

    private static function client(Origin $origin, int $answer): Client
    {
        return new Client(new Options(baseUrl: "{$origin->baseUrl}/answer/{$answer}", retries: 1, timeout: 5.0));
    }

    private static function refusal(Client $client): ?VPNDetectionException
    {
        try {
            self::assertInstanceOf(Result::class, $client->lookup('8.8.8.8'));
            return null;
        } catch (VPNDetectionException $e) {
            return $e;
        }
    }
}
