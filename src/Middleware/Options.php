<?php

declare(strict_types=1);

namespace VPNDetection\Middleware;

use JsonSerializable;
use Psr\SimpleCache\CacheInterface;
use VPNDetection\Errors;
use VPNDetection\Client;

/**
 * How a middleware behaves.
 *
 * Everything is optional, though a server almost certainly wants an `apiKey`: create a free one
 * in the console.
 */
final class Options implements JsonSerializable
{
    public readonly float $timeout;
    public readonly int $retries;

    public function __construct(
        /**
         * An existing client to use. Prefer this if you already hold one: two clients
         * mean two caches, and a cache is per instance because two keys can be on
         * different plans and entitled to different fields.
         */
        public readonly ?Client $client = null,
        /** With none, or a blank one, and no `client`, the middleware warns when it is built. */
        #[\SensitiveParameter]
        public readonly ?string $apiKey = null,
        /**
         * Where the API is, null for the default. One no request can be sent to is refused when the
         * middleware is built. Ignored when `client` is given.
         */
        #[\SensitiveParameter]
        public readonly ?string $baseUrl = null,
        /**
         * Seconds a lookup may hold the request. Null is the default, 2.5, a much tighter bound
         * than the client's own 30. Ignored when `client` is given.
         */
        ?float $timeout = null,
        /** Retry attempts for a transient failure. Null is the default, 0, unlike the client's 2. */
        ?int $retries = null,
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
        /**
         * Where warnings go. Defaults to error_log. Each warning goes once an hour across requests
         * where the client has a PSR-16 store (`cacheStore`), and once per `Core` otherwise, which is
         * once per request under PHP-FPM. The one about a client address that is not public counts
         * as one warning whatever the address, and names the first. A lookup that fails on `network`,
         * `server_error` or `rate_limited` is a warning at most once a minute, held in that store too:
         * with none, once per `Core`, which under PHP-FPM is every request that fails.
         *
         * @var null|callable(string): void
         */
        public readonly mixed $onWarn = null,
        /**
         * A PSR-16 cache to keep answers in across requests, such as your
         * framework's: under PHP-FPM or mod_php the client is built for every
         * request, and its own cache with it. It also holds the once-a-minute lines
         * about failed lookups and the once-an-hour warnings across requests. Ignored when `client`
         * is given: that client's own store, if it has one, serves instead.
         */
        public readonly ?CacheInterface $cacheStore = null,
        /**
         * Send the request's own `User-Agent` with its lookup when it names a
         * crawler and the client address is public, and never refuse a request
         * whose answer's `userAgent->verdict` is `verified`, whatever the
         * condition matches; the answer is still attached. Any other agent, or
         * none, is not sent, since its verdict could only be `not_bot`. One
         * address is looked up with at most
         * `Core::MAX_AGENTS_PER_ADDRESS` crawler agents an hour: past those its
         * lookup sends none, and a request passes as a crawler only where the
         * answer's `bot->verified` is true. The agents an address was looked up
         * with are remembered in the client's PSR-16 store where it has one
         * (`cacheStore`), since under PHP-FPM this core lives for one request,
         * and in the core otherwise. Only an answer from a plan that answers
         * `user_agent` carries a verdict. Off by default: on, the cache holds an answer per address and
         * crawler agent rather than per address.
         */
        public readonly bool $allowBots = false,
        /**
         * Where error-level messages go: a spent quota, a `429` the client raises as `quota_exceeded`
         * (as it does a lookup whose answer carries `capReached` true, none does today), a key the
         * API refuses (`unauthorized`, `forbidden`) and a base URL that answers `404`. The quota at
         * most once a minute, and so the other two between them, across
         * requests where the client has a PSR-16 store (`cacheStore`), and per `Core` otherwise, which
         * is per request under PHP-FPM. Defaults to `error_log`, prefixed `error`; an adapter points it
         * at its framework's logger.
         *
         * @var null|callable(string): void
         */
        public readonly mixed $onError = null,
    ) {
        $this->timeout = $timeout ?? 2.5;
        $this->retries = $retries ?? 0;
    }

    /**
     * What `var_dump` and `print_r` show: neither the key nor a login in the base URL.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return array_merge(get_object_vars($this), [
            'apiKey' => $this->apiKey === null ? null : '(hidden)',
            'baseUrl' => $this->baseUrl === null ? null : Errors::shownBase($this->baseUrl),
        ]);
    }

    /**
     * What `json_encode` writes, a log's context included: the same as `var_dump`.
     *
     * @return array<string, mixed>
     */
    public function jsonSerialize(): array
    {
        return $this->__debugInfo();
    }
}
