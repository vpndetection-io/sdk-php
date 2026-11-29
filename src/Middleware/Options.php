<?php

declare(strict_types=1);

namespace VPNDetection\Middleware;

use Psr\SimpleCache\CacheInterface;
use VPNDetection\Client;

/**
 * How a middleware behaves.
 *
 * Everything is optional except that you almost certainly want an `apiKey`: the free
 * allowance is counted per source address, and a server is one source address.
 */
final class Options
{
    public function __construct(
        /**
         * An existing client to use. Prefer this if you already hold one: two clients
         * mean two caches, and a cache is per instance because two keys can be on
         * different plans and entitled to different fields.
         */
        public readonly ?Client $client = null,
        public readonly ?string $apiKey = null,
        public readonly ?string $baseUrl = null,
        /**
         * Seconds a lookup may hold the request. Defaults to 2.5, a much tighter bound
         * than the client's own 30. Ignored when `client` is given.
         */
        public readonly float $timeout = 2.5,
        /** Retry attempts for a transient failure. Defaults to 0, unlike the client's 2. */
        public readonly int $retries = 0,
        /** @var null|callable(mixed): ?string How the client address is decided. */
        public readonly mixed $ipSelector = null,
        /**
         * What to block on, as an array. Leave it null to only enrich the request and
         * leave the decision to your own code.
         *
         * @var array<mixed>|null
         */
        public readonly ?array $blockCondition = null,
        /**
         * Block when the lookup itself fails, a capped one included. Defaults to false, so our
         * outage does not become yours.
         */
        public readonly bool $failClosed = false,
        /** One of `warn`, `throw` or `ignore`. */
        public readonly string $onMissingField = 'warn',
        /** @var null|callable(mixed): bool Skip classification for this request entirely. */
        public readonly mixed $skip = null,
        /** @var null|callable(string): void Where warnings go. Defaults to error_log. */
        public readonly mixed $onWarn = null,
        /**
         * A PSR-16 cache to keep answers in across requests, such as your
         * framework's: under PHP-FPM or mod_php the client is built for every
         * request, and its own cache with it. Ignored when `client` is given.
         */
        public readonly ?CacheInterface $cacheStore = null,
        /**
         * Send the request's own `User-Agent` with its lookup when it names a
         * crawler, and never refuse a request whose answer's `userAgent->verdict`
         * is `verified`, whatever the condition matches; the answer is still
         * attached. Any other agent, or none, is not sent, since its verdict could
         * only be `not_bot`. One address is looked up with at most
         * `Core::MAX_AGENTS_PER_ADDRESS` crawler agents an hour: past those its
         * lookup sends none, and a request passes as a crawler only where the
         * answer's `bot->verified` is true. The agents an address was looked up
         * with are remembered in the client's PSR-16 store where it has one
         * (`cacheStore`), since under PHP-FPM this core lives for one request,
         * and in the core otherwise. Only an answer with every field
         * carries a verdict, so a keyless client never lets anything through by
         * it. Off by default: on, the cache holds an answer per address and
         * crawler agent rather than per address.
         */
        public readonly bool $allowBots = false,
        /**
         * Where error-level messages go: a capped lookup, which the client raises as
         * `quota_exceeded`, at most one a minute per `Core`. Defaults to `error_log`, prefixed
         * `error`; an adapter points it at its framework's logger.
         *
         * @var null|callable(string): void
         */
        public readonly mixed $onError = null,
    ) {
    }
}
