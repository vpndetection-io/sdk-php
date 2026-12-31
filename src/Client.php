<?php

declare(strict_types=1);

namespace VPNDetection;

use Composer\InstalledVersions;
use Exception;
use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Promise\Each;
use GuzzleHttp\Promise\PromiseInterface;
use GuzzleHttp\Psr7\Uri;
use GuzzleHttp\Psr7\Utils;
use InvalidArgumentException;
use OutOfBoundsException;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\SimpleCache\CacheInterface;
use TypeError;
use ValueError;
use VPNDetection\Internal\Api\EntitlementApi as WireEntitlementApi;
use VPNDetection\Internal\Api\DatabaseApi as WireDatabaseApi;
use VPNDetection\Internal\Api\LookupApi;
use VPNDetection\Internal\Configuration;
use VPNDetection\Internal\Model\BatchLookupRequest;
use VPNDetection\Internal\Model\Entitlement as WireEntitlement;
use VPNDetection\Internal\Model\LookupResponse;

/**
 * A client for the VPNDetection API.
 *
 * Create a free API key in the console and pass it in: a free key answers the core answer on its
 * organization's quota, and a paid plan answers more fields. A database download needs a key
 * carrying the `db.download` scope; the `$oauth` calls take none.
 *
 * The cache is per instance, so an answer is never shared between two clients
 * holding different API keys and therefore entitled to different fields. A
 * PSR-16 store given as `cacheStore` is shared, and keys its entries by the API
 * key as well.
 */
final class Client
{
    public const DEFAULT_BASE_URL = 'https://api.vpndetection.io';

    /** In the API's own words, and without the text, which a visitor may have written. */
    private const NOT_AN_ADDRESS = 'not a valid IP address';

    /** The most addresses POST /batch takes in one call; a larger batch is sent in chunks of this size. */
    private const BATCH_MAX = 1000;
    /** The longest body POST /batch reads: a longer one is refused whole, with a 413. */
    private const BATCH_MAX_BYTES = 3 * 1024 * 1024;
    /** A batch's body before any address is in it. */
    private const BATCH_ENVELOPE = '{"ips":[],"user_agents":{}}';

    /** One to four decimal, octal or hexadecimal parts and a trailing dot: Guzzle sends to no such host. */
    private const DOTTED_NUMBER = '/\A(?:0x[0-9a-f]+|0[0-7]*|[1-9][0-9]*)(?:\.(?:0x[0-9a-f]+|0[0-7]*|[1-9][0-9]*)){0,3}\.+\z/i';

    private readonly LookupApi $lookupApi;
    private readonly WireEntitlementApi $entitlementApi;
    private readonly Transport $transport;
    private readonly ?AnswerCache $cache;
    private readonly ?CacheInterface $store;
    private readonly int $concurrency;

    /** The dataset downloads, for keys that carry the `db.download` scope. */
    public readonly DatabaseApi $database;

    /**
     * Sign a person in on their own machine with the OAuth device flow, so a
     * program can be handed one of their API keys instead of asking for it.
     */
    public readonly OauthApi $oauth;

    /**
     * @throws InvalidArgumentException `baseUrl` is not one a request can be sent to.
     */
    public function __construct(#[\SensitiveParameter] Options $options = new Options())
    {
        $ownHttp = $options->httpClient === null && !self::guzzleHandlerReplaced();
        $baseUrl = self::usableBaseUrl($options->baseUrl, $ownHttp);
        $config = (new Configuration())
            ->setHost($baseUrl)
            ->setUserAgent(self::userAgent());
        // Set only when there is one: `Authorization: Bearer ` with nothing
        // after it reads as a wrong key rather than as no key, and a key of
        // blanks alone sent just that until it was trimmed (4.11.0).
        $apiKey = trim($options->apiKey ?? '');
        if ($apiKey !== '') {
            $config->setAccessToken($apiKey);
        }

        $http = $options->httpClient ?? new GuzzleClient();
        $this->lookupApi = new LookupApi($http, $config);
        $this->entitlementApi = new WireEntitlementApi($http, $config);
        $this->transport = new Transport(
            $http,
            $options->retries,
            $options->timeout,
            ownHttp: $ownHttp,
        );
        $this->store = $options->cache ? $options->cacheStore : null;
        $this->cache = match (true) {
            !$options->cache => null,
            $options->cacheStore !== null => new StoreCache(
                $options->cacheStore,
                $options->cacheTtlSeconds,
                new \SensitiveParameterValue($apiKey . "\0" . $baseUrl),
            ),
            default => new Cache($options->cacheMaxSize, $options->cacheTtlSeconds),
        };
        $this->concurrency = $options->concurrency;
        $this->database = new DatabaseApi(new WireDatabaseApi($http, $config), $this->transport, self::userAgent());
        $this->oauth = new OauthApi($this->transport, $baseUrl, self::userAgent());
    }

    /**
     * The base URL with no trailing slash. One no request can be sent to is refused here: every call
     * failed with nothing sent, so a middleware let every visitor through. The message leaves the URL
     * out, since it may hold a login. A caller's own HTTP client, or a replaced Guzzle default handler,
     * may resolve a relative one or send another scheme, so there only one that is no URL is refused.
     */
    private static function usableBaseUrl(#[\SensitiveParameter] string $configured, bool $ownHttp): string
    {
        $baseUrl = rtrim($configured, '/');
        try {
            $uri = new Uri("{$baseUrl}/path");
            // Guzzle sends one with a host and no scheme, such as localhost:8080, over http.
            $usable = !$ownHttp || (self::sendableHost($uri->getHost())
                && in_array($uri->getScheme(), ['', 'http', 'https'], true));
        } catch (InvalidArgumentException) {
            $usable = false;
        }
        if (!$usable) {
            throw new InvalidArgumentException('baseUrl is not an http or https URL with a host');
        }
        // A browser ends the host at a `\` and drops a tab or a line break, where Guzzle reads all before an
        // `@` as a login: `https://api.example.test\@other.test` is the host other.test, and the key went there.
        if (preg_match('~\A(?:(?:[a-z][a-z0-9+.-]*:)?//)?+[^/?#\\\\\x00-\x1F\x7F]*+[\\\\\x00-\x1F\x7F]~i', $baseUrl) === 1) {
            throw new InvalidArgumentException(
                'baseUrl has a backslash or a control character, such as a tab or a line break, before its path: '
                . 'in a user name or password write a backslash as %5C',
            );
        }
        // A password pasted with its `/`, `?` or `#` unencoded ends the host early, so the rest of it
        // would be sent as a path to another host and printed in errors.
        // With no scheme too, as `user:12/secret@host`; the `?+` keeps the `//` from being read as a path.
        if (preg_match('~\A(?:(?:[a-z][a-z0-9+.-]*:)?//)?+[^/?#]*+[/?#].*@~is', $baseUrl) === 1) {
            throw new InvalidArgumentException(
                'baseUrl has an "@" after its host: write an "@" in the path as %40, '
                . 'and a "/", "?" or "#" in a password as %2F, %3F or %23',
            );
        }
        return $baseUrl;
    }

    // Whether Guzzle's own handlers send to a host. They parse the ones refused here and then fail
    // every request: a space, a `%` or anything past ASCII, brackets round anything but an IPv6
    // address, and a number with a trailing dot, which a name may keep. The last characters are ones
    // curl takes in no host name, as an unfilled `{host}` or `$HOST` holds.
    private static function sendableHost(string $host): bool
    {
        if ($host === '' || preg_match('/[^\x21-\x7E]|%/', $host) !== 0) {
            return false;
        }
        if (strpbrk($host, '[]') !== false) {
            return $host[0] === '[' && str_ends_with($host, ']')
                && filter_var(substr($host, 1, -1), FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
        }
        return preg_match(self::DOTTED_NUMBER, $host) === 0 && strpbrk($host, '!"$&\'()*+,;<=>^`{}') === false;
    }

    // An app can replace Guzzle's default handler for the whole process (8.x's
    // `Utils::setDefaultHandlerFactory`), and a client built after that is on it. No method says
    // whether one did, so the property is read, and where it is gone the answer is yes.
    private static function guzzleHandlerReplaced(): bool
    {
        if (!method_exists(\GuzzleHttp\Utils::class, 'setDefaultHandlerFactory')) {
            return false;
        }
        return !property_exists(\GuzzleHttp\Utils::class, 'defaultHandlerFactory')
            || (new \ReflectionProperty(\GuzzleHttp\Utils::class, 'defaultHandlerFactory'))->getValue() !== null;
    }

    /**
     * @internal
     *
     * The PSR-16 store this client keeps its answers in, or null when it keeps them itself:
     * the middleware keeps its per-address records there too, where a request builds the
     * client afresh.
     */
    public function cacheStore(): ?CacheInterface
    {
        return $this->store;
    }

    /**
     * Whether an address is private, loopback, link-local, documentation,
     * multicast or otherwise not routable, including the IPv6 equivalents and
     * the 6to4 and Teredo ranges.
     *
     * These are the addresses `lookup` answers locally. Exposed here so the check
     * is reachable from the client you already hold; `Bogon::isBogon` is the same
     * function without one.
     */
    public function isBogon(string $ip): bool
    {
        return Bogon::isBogon($ip);
    }

    /**
     * Classify one address.
     *
     * A bogon is answered locally and never reaches the network. A string that is no IPv4 or
     * IPv6 address is a `BadRequest` with no status, and nothing is sent. Everything else is
     * served, then cached for this instance.
     *
     * A key past its organization's quota gets a `429` without `Retry-After`, which raises
     * `quota_exceeded` and is never retried until the quota resets. An answer whose `capReached`
     * is true (none is today) raises `CapReachedException` instead, never retried: its `result`
     * holds the answer. The cache holds it for a minute at most and raises it again on every
     * hit. No option turns that off.
     *
     * `userAgent` is the `User-Agent` of the request you are deciding on: on a paid
     * plan the answer then carries `userAgent`, whose bot it names and
     * whether this address bears that out. An empty one is none. The answer is
     * cached apart from the address's plain answer and from another agent's.
     *
     * @param array{retries?: int, timeout?: float, userAgent?: ?string} $options Per-call overrides.
     * @throws CapReachedException When the answer is capped, carrying it as `result`.
     * @throws VPNDetectionException Any other failure.
     */
    public function lookup(string $ip, array $options = []): Result
    {
        CallOptions::assert($options, ['retries', 'timeout', 'userAgent']);
        return $this->transport->await($this->lookupAsync($ip, $options));
    }

    /**
     * Classify the address this client is calling from.
     *
     * The same answer `lookup` would give for that address, at the same cost
     * against your quota. The address is the one our edge observed, so a
     * call made through a proxy or a VPN reports the exit it left through -
     * usually the point of asking.
     *
     * Deliberately NOT cached. The cache is keyed by address, and which address
     * this is IS the question: a machine that moves between networks would
     * otherwise be told where it used to be.
     *
     * A capped answer raises as `lookup`'s does.
     *
     * @param array{retries?: int, timeout?: float, userAgent?: ?string} $options Per-call overrides;
     *     `userAgent` as `lookup` takes it.
     * @throws CapReachedException When the answer is capped, carrying it as `result`.
     * @throws VPNDetectionException Any other failure.
     */
    public function myIp(array $options = []): Result
    {
        CallOptions::assert($options, ['retries', 'timeout', 'userAgent']);
        $request = self::withUserAgent($this->lookupApi->lookupMyIpRequest(), CallOptions::userAgent($options));
        return $this->transport->await($this->transport->sendAsync(
            $request, $options['retries'] ?? null, CallOptions::timeout($options),
            read: self::result(...),
        )->then(self::answered(...)));
    }

    /**
     * What this client's key is entitled to, and how much of it has been used.
     *
     * Named for what it answers rather than `me`, which sits one letter from
     * `myIp` and means something quite different: one is which address you are
     * calling FROM, the other is what the key you are calling WITH may spend.
     *
     * Usage counts against your organization's quota, from `windowStart` to
     * `windowEnd`, and it is the same number a lookup is gated on. It can lag by a few seconds, because
     * requests are counted in memory and flushed in aggregate.
     *
     * Deliberately NOT cached: the whole point is what has been spent, and a
     * cached answer is a wrong one within seconds of the next request.
     *
     * @param array{retries?: int, timeout?: float} $options Per-call overrides.
     * @throws VPNDetectionException
     */
    public function myEntitlement(array $options = []): Entitlement
    {
        CallOptions::assert($options, ['retries', 'timeout']);
        $request = $this->entitlementApi->myEntitlementRequest();
        return $this->transport->await($this->transport->sendAsync(
            $request, $options['retries'] ?? null, CallOptions::timeout($options),
            read: static fn (ResponseInterface $r): Entitlement => Entitlement::fromWire(
                Transport::toModel((string) $r->getBody(), WireEntitlement::class, $r->getStatusCode()),
            ),
        ));
    }

    /**
     * Classify many addresses in as few requests as possible.
     *
     * Bogons are answered locally and cached answers are reused; everything else
     * goes to the batch endpoint in chunks of up to 1000 addresses and 3 MB of
     * body, so an over-long line never fails the others, with at most
     * `concurrency` chunks in flight. Keyed by address rather than positional, so
     * duplicates in the input collapse to a single entry and the caller never has
     * to line two lists up. An address that fails carries its error as its value,
     * so one bad entry cannot lose the rest of the answers: the API reports a
     * per-entry failure with the status the single lookup would have answered,
     * and a chunk that fails as a whole marks every address in it, so an address
     * past the organization's quota carries `QuotaExceeded`. The batch endpoint
     * needs a paid plan: a free-plan key's request of two or more carries a
     * `BadRequest` (HTTP 402) for every address. A request of one address is
     * answered as its lookup would be. An entry whose `capReached` is true (none
     * is today) is that address's `CapReachedException`, carrying the entry's
     * answer as `result`, fresh or from the cache; the other entries are answered.
     *
     * `userAgents` maps an address, as you pass it in `$ips`, to the `User-Agent`
     * of the request you are deciding on, as `lookup` takes one; an address
     * without one, or with an empty one, is looked up plainly.
     *
     * PHP keys a whole number's text, such as `0`, as an integer: `$answers['0']` reads it, and
     * `(string) $key` gives the text back where the keys are walked.
     *
     * An entry that is not a string is an `InvalidArgumentException`, before anything is looked up or sent.
     *
     * @param iterable<string> $ips
     * @param array{retries?: int, concurrency?: int, timeout?: float, userAgents?: array<string, ?string>} $options
     *     Per-call overrides.
     * @return array<string, Result|VPNDetectionException> Keyed by address, in input order.
     * @throws InvalidArgumentException An entry of `$ips` is not a string, or an option is refused.
     */
    public function lookupBatch(iterable $ips, array $options = []): array
    {
        CallOptions::assert($options, ['retries', 'concurrency', 'timeout', 'userAgents']);
        $concurrency = $options['concurrency'] ?? $this->concurrency;
        $agents = $options['userAgents'] ?? [];

        $seen = [];
        foreach ($ips as $ip) {
            // Before anything is looked up or sent: an array or an object is no array key, and a
            // number, null or `true` would be one, and go out as the address "1" or "".
            if (!is_string($ip)) {
                throw new InvalidArgumentException(
                    sprintf('each address must be a string, not %s', get_debug_type($ip)),
                );
            }
            $seen[$ip] = true;
        }
        // An IPv4-mapped address is looked up as the IPv4 address it carries, any other IPv6
        // address in its canonical text, and each answer keyed as the caller passed it. Each
        // pair of address and user agent is asked once: an answer with an agent is not the
        // address's plain one.
        $asked = array_map(strval(...), array_keys($seen));
        $keys = [];
        $pairs = [];
        foreach ($asked as $i => $ip) {
            $wire = self::wire($ip);
            $agent = $agents[$ip] ?? '';
            $keys[$i] = self::cacheKey($wire, $agent);
            $pairs[$keys[$i]] ??= [$wire, $agent];
        }

        $answers = [];
        $routable = [];
        foreach ($pairs as $key => [$wire, $agent]) {
            if (Bogon::isBogon($wire)) {
                $answers[$key] = Bogon::result($wire);
                continue;
            }
            // Text that is not UTF-8 cannot go in a JSON body, and lost every address of the batch.
            if (preg_match('//u', $wire) !== 1) {
                $answers[$key] = new VPNDetectionException(ErrorKind::BadRequest, self::NOT_AN_ADDRESS);
                continue;
            }
            $routable[(string) $key] = [$wire, $agent];
        }
        // One read for the whole batch, which a store across the network needs.
        $hits = $this->cache?->getMany(array_map(strval(...), array_keys($routable))) ?? [];
        // A request names an address once, so one asked with two user agents
        // goes in a second round of chunks.
        $rounds = [];
        $asks = [];
        foreach ($routable as $key => [$wire, $agent]) {
            if (isset($hits[$key])) {
                $answers[$key] = $hits[$key];
                continue;
            }
            $asks[$wire] = ($asks[$wire] ?? -1) + 1;
            $rounds[$asks[$wire]][] = [$wire, $agent];
        }

        // A generator, so only `concurrency` chunks are in flight at once: creating
        // a promise starts its transfer, and an eagerly built list would put every
        // chunk in flight regardless of the limit.
        $chunks = (function () use ($rounds, $options): iterable {
            foreach ($rounds as $pending) {
                foreach (self::chunks($pending) as $chunk) {
                    yield $this->lookupChunkAsync($chunk, $options);
                }
            }
        })();
        Each::ofLimit(
            $chunks,
            $concurrency,
            function (array $value) use (&$answers): void {
                foreach ($value as $key => $answer) {
                    $answers[$key] = $answer;
                }
            },
        )->wait();

        // Reinstated in input order: the callbacks fire in completion order, and
        // a caller iterating the result should see what they passed in.
        $ordered = [];
        // A failed chunk's addresses share one error, and go on sharing it once it is rebuilt.
        $scrubbed = new \WeakMap();
        foreach ($asked as $i => $ip) {
            $answer = $answers[$keys[$i]];
            if ($answer instanceof VPNDetectionException) {
                $ordered[$ip] = $scrubbed[$answer] ??= Errors::scrubbed($answer);
                continue;
            }
            // Cached as the answer it is, so each hit raises again.
            $ordered[$ip] = $answer->capReached === true ? Errors::capped($answer) : $answer;
        }
        return $ordered;
    }

    /**
     * The requests one round is sent in, each of at most BATCH_MAX addresses and a body the API reads.
     * An address too long to fit is sent alone, and the API's 413 is its error. Measured address by
     * address, so very long ones are never encoded together.
     *
     * @param list<array{0: string, 1: string}> $pending Each address with its user agent, '' for none.
     * @return list<list<array{0: string, 1: string}>>
     */
    private static function chunks(array $pending): array
    {
        $chunks = [];
        $chunk = [];
        $bytes = strlen(self::BATCH_ENVELOPE);
        foreach ($pending as [$ip, $agent]) {
            // Its text and a comma in `ips`, and the text again beside its agent in `user_agents`.
            $size = self::jsonBytes($ip) + 1
                + ($agent === '' ? 0 : self::jsonBytes($ip) + self::jsonBytes($agent) + 2);
            if (count($chunk) === self::BATCH_MAX || ($chunk !== [] && $bytes + $size > self::BATCH_MAX_BYTES)) {
                $chunks[] = $chunk;
                $chunk = [];
                $bytes = strlen(self::BATCH_ENVELOPE);
            }
            $chunk[] = [$ip, $agent];
            $bytes += $size;
        }
        if ($chunk !== []) {
            $chunks[] = $chunk;
        }
        return $chunks;
    }

    // What a string takes in the body, escaped as the generated request escapes it. One longer than
    // any body is not encoded at all.
    private static function jsonBytes(string $text): int
    {
        return strlen($text) > self::BATCH_MAX_BYTES
            ? strlen($text)
            : strlen((string) json_encode($text, JSON_INVALID_UTF8_SUBSTITUTE));
    }

    /**
     * One POST /batch, mapped back onto the addresses it was asked about. A
     * chunk-level failure - the call refused, the transport failing, an answer
     * it cannot read, the retries exhausted - becomes every address's error,
     * exactly as it would have been had each been looked up alone. Never
     * rejects: the failure is the value.
     *
     * `user_agents` is sent only when an address of this chunk carries one, keyed
     * by the address exactly as `ips` sends it: the API matches it by string.
     *
     * @param list<array{0: string, 1: string}> $chunk Each address with its user agent, '' for none.
     * @param array{retries?: int, concurrency?: int, timeout?: float} $options
     * @return PromiseInterface Resolving to array<string, Result|VPNDetectionException>, keyed by `cacheKey`.
     */
    private function lookupChunkAsync(array $chunk, array $options): PromiseInterface
    {
        $ips = array_column($chunk, 0);
        $agents = [];
        foreach ($chunk as [$ip, $agent]) {
            if ($agent !== '') {
                // A visitor's agent may not be UTF-8: its bad bytes are replaced rather than losing the batch.
                $agents[$ip] = json_decode((string) json_encode($agent, JSON_INVALID_UTF8_SUBSTITUTE));
            }
        }
        $request = $this->lookupApi->lookupBatchRequest(new BatchLookupRequest(['ips' => $ips]));
        if ($agents !== []) {
            // An object by force: the lines `0`, `1` and on are integer keys, which encode as a list.
            // The generated model takes an array alone, so the body is written here.
            $body = ['ips' => $ips, 'user_agents' => (object) $agents];
            $request = $request->withBody(Utils::streamFor(json_encode($body, JSON_THROW_ON_ERROR)));
        }
        return $this->transport->sendAsync(
            $request, $options['retries'] ?? null, CallOptions::timeout($options),
            read: static function (ResponseInterface $r) use ($chunk, $ips): array {
                $byAddress = self::chunkAnswers($r, $ips);
                $answers = [];
                foreach ($chunk as [$ip, $agent]) {
                    $answers[self::cacheKey($ip, $agent)] = $byAddress[$ip];
                }
                return $answers;
            },
        )->then(
            function (array $answers): array {
                $this->cache?->setMany(array_filter(
                    $answers,
                    static fn (Result|VPNDetectionException $answer): bool => $answer instanceof Result,
                ));
                return $answers;
            },
            function (mixed $reason) use ($chunk): array {
                $error = Errors::coerce($reason);
                $answers = [];
                foreach ($chunk as [$ip, $agent]) {
                    $answers[self::cacheKey($ip, $agent)] = $error;
                }
                return $answers;
            },
        );
    }

    /** @param array{retries?: int, timeout?: float, userAgent?: ?string} $options */
    private function lookupAsync(string $ip, array $options): PromiseInterface
    {
        $ip = self::wire($ip);
        if (Bogon::isBogon($ip)) {
            return Create::promiseFor(Bogon::result($ip));
        }
        if (!Bogon::isAddress($ip)) {
            throw new VPNDetectionException(ErrorKind::BadRequest, self::NOT_AN_ADDRESS);
        }
        $agent = CallOptions::userAgent($options);
        $key = self::cacheKey($ip, $agent);
        $hit = $this->cache?->get($key);
        if ($hit !== null) {
            return Create::promiseFor($hit)->then(self::answered(...));
        }
        $request = self::withUserAgent($this->lookupApi->lookupIpRequest($ip), $agent);
        return $this->transport->sendAsync(
            $request, $options['retries'] ?? null, CallOptions::timeout($options),
            read: self::result(...),
        )->then(
            function (Result $result) use ($key): Result {
                $this->cache?->set($key, $result);
                return self::answered($result);
            },
        );
    }

    /**
     * The answer, or the `CapReachedException` its `capReached` makes of it. Applied after the
     * answer is cached, which holds it as it is for a minute at most.
     */
    private static function answered(Result $result): Result
    {
        if ($result->capReached === true) {
            throw Errors::capped($result);
        }
        return $result;
    }

    /**
     * The address as it is judged, sent and cached: the IPv4 address an IPv4-mapped one carries,
     * any other valid IPv6 address in its canonical text (RFC 5952, as the API writes `ip`), so
     * every spelling of it is one cache entry and one request. A bogon keeps the text it came as,
     * which its local answer carries as `ip`; an IPv4 address and a string that is no address
     * are left as given.
     */
    private static function wire(string $ip): string
    {
        $ip = Bogon::unmapped($ip);
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false || Bogon::isBogon($ip)) {
            return $ip;
        }
        $packed = inet_pton($ip);
        return $packed === false ? $ip : (string) inet_ntop($packed);
    }

    /**
     * Where an answer is cached: the address alone for a plain lookup, and the
     * address with the user agent for one that sent an agent, whose answer
     * carries a verdict the plain one lacks.
     */
    private static function cacheKey(string $ip, string $agent): string
    {
        return $agent === '' ? $ip : "{$ip}\0{$agent}";
    }

    /**
     * The query parameter added here rather than through the generated builder,
     * which refuses an agent past the spec's 1024 characters: the API cuts a
     * longer one and answers, so it is sent. Percent-encoded whole, so a `+` in an
     * agent (`+http://www.google.com/bot.html`) is not read back as a space.
     */
    private static function withUserAgent(RequestInterface $request, string $agent): RequestInterface
    {
        if ($agent === '') {
            return $request;
        }
        $uri = $request->getUri();
        $param = 'user_agent=' . rawurlencode($agent);
        return $request->withUri($uri->withQuery($uri->getQuery() === '' ? $param : "{$uri->getQuery()}&{$param}"));
    }

    private static function result(ResponseInterface $response): Result
    {
        $body = (string) $response->getBody();
        $status = $response->getStatusCode();
        return Result::fromWire(
            Transport::toModel($body, LookupResponse::class, $status),
            Transport::toArray($body, $status),
        );
    }

    /**
     * A batch answer must carry both of its members: without them it is no answer
     * for any address, and is retried like an outage. One entry that cannot be read
     * is that address's error alone, as a per-entry failure from the API is.
     *
     * @param list<string> $chunk
     * @return array<string, Result|VPNDetectionException>
     */
    private static function chunkAnswers(ResponseInterface $response, array $chunk): array
    {
        $status = $response->getStatusCode();
        $text = (string) $response->getBody();
        $body = Transport::toArray($text, $status);
        $results = $body['results'] ?? null;
        $errors = $body['errors'] ?? null;
        if (!is_array($results) || !is_array($errors)) {
            throw Errors::malformed('expected the results and errors of a batch', $status);
        }
        // Each entry is checked as decoded with objects, where `{}` is not `[]`.
        $entries = (array) json_decode($text, false)->results;
        $answers = [];
        foreach ($chunk as $ip) {
            if (array_key_exists($ip, $results)) {
                $answers[$ip] = self::entryResult($entries[$ip], $results[$ip], $status);
            } elseif (isset($errors[$ip]) && is_array($errors[$ip])) {
                $answers[$ip] = self::entryError($errors[$ip], $status);
            } else {
                $answers[$ip] = new VPNDetectionException(
                    ErrorKind::ServerError, "the batch answer did not include {$ip}", $status,
                );
            }
        }
        return $answers;
    }

    /**
     * A status no response can carry threw, and failed every address of the chunk.
     *
     * @param array<mixed> $error
     */
    private static function entryError(array $error, int $batchStatus): VPNDetectionException
    {
        $status = $error['status'] ?? 500;
        $message = $error['error'] ?? '';
        if (!is_int($status) || $status < 400 || $status > 599 || !is_string($message)) {
            return Errors::malformed('the error of this address is unreadable', $batchStatus);
        }
        return Errors::fromEntry($status, $message);
    }

    private static function entryResult(mixed $entry, mixed $raw, int $status): Result|VPNDetectionException
    {
        try {
            return Result::fromWire(Transport::fromDecoded($entry, LookupResponse::class, $status), $raw);
        } catch (VPNDetectionException $e) {
            return $e;
        } catch (Exception | TypeError | ValueError $e) {
            return Errors::malformed($e->getMessage(), $status, $e);
        }
    }

    private static function userAgent(): string
    {
        static $agent = null;
        return $agent ??= sprintf('vpndetection-php/%s php/%s', self::version(), PHP_VERSION);
    }

    // Read from composer's own install metadata rather than a constant, which
    // would be one more thing to remember to bump alongside the release tag.
    private static function version(): string
    {
        if (!class_exists(InstalledVersions::class)) {
            return 'dev';
        }
        try {
            return self::bare(InstalledVersions::getPrettyVersion('vpndetection/vpndetection') ?? 'dev');
        } catch (OutOfBoundsException) {
            return 'dev';
        }
    }

    // Composer names an installed release by its tag, v4.15.0, where every other
    // SDK's User-Agent carries the bare version.
    private static function bare(string $version): string
    {
        return (string) preg_replace('/^v(?=\d)/', '', $version);
    }
}
