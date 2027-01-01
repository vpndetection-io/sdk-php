<?php

declare(strict_types=1);

namespace VPNDetection;

use DateTimeImmutable;
use DateTimeZone;
use Exception;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Exception\NetworkException;
use GuzzleHttp\Exception\RequestException;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;
use Throwable;

/**
 * @internal
 *
 * Turns a response or a transport failure into the one exception type this
 * library throws.
 */
final class Errors
{
    /**
     * The three forms of HTTP date a recipient accepts (RFC 9110, section 5.6.7):
     * IMF-fixdate, RFC 850 and asctime, all in GMT. The first group is the date without
     * its day of the week.
     */
    private const HTTP_DATE = '/^(?|(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), (\d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT)'
        . '|(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), (\d{2}-[A-Z][a-z]{2}-\d{2} \d{2}:\d{2}:\d{2} GMT)'
        . '|(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) ([A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2} \d{4}))$/';

    /** The user and password in a URL's authority. */
    private const URL_LOGIN = '~(?<=//)[^/\s"?#]*@~';

    /**
     * A URL's query, in any form of link, to a space or a quote: a `'` or a `)` may be part of it,
     * bar the `): ` that closes PHP's `fopen(...)`.
     */
    private const URL_QUERY = '~(?<=\S)\?(?:(?!\):\s)[^\s"])*~';

    /**
     * @param string|null $context Replaces the body as the source of the message, for a response
     *                             whose body must NOT be read: nothing bounds the size of an object
     *                             storage error page, and the status is what separates a lapsed
     *                             link from a refused one.
     */
    public static function fromResponse(
        ResponseInterface $response,
        ?string $context = null,
    ): VPNDetectionException {
        $status = $response->getStatusCode();
        $message = $context !== null
            ? sprintf('%s (status %d)', $context, $status)
            : self::messageOf((string) $response->getBody())
                ?? sprintf('request failed with status %d', $status);
        $retryAfter = self::parseRetryAfter($response->getHeaderLine('Retry-After'));

        if ($status === 429) {
            // Present means transient, absent means a quota is spent.
            // Nothing else in the response separates the two.
            return $retryAfter === null
                ? new VPNDetectionException(ErrorKind::QuotaExceeded, $message, $status)
                : new VPNDetectionException(ErrorKind::RateLimited, $message, $status, $retryAfter);
        }
        if ($status === 400) {
            return new VPNDetectionException(ErrorKind::BadRequest, $message, $status);
        }
        if ($status === 401) {
            return new VPNDetectionException(ErrorKind::Unauthorized, $message, $status);
        }
        if ($status === 403) {
            return new VPNDetectionException(ErrorKind::Forbidden, $message, $status);
        }
        // Any other 4xx is a CLIENT error. Falling through to the server_error
        // default would make it retryable, so a bad dataset ID would be retried
        // twice before failing. Only 5xx and transport failures are worth a retry.
        if ($status < 500) {
            return new VPNDetectionException(ErrorKind::BadRequest, $message, $status);
        }
        return new VPNDetectionException(ErrorKind::ServerError, $message, $status);
    }

    /**
     * A per-entry failure inside a successful batch: the status the single lookup
     * would have answered, and its message, with no headers at all - so a 429
     * here is a spent quota, which is the only kind the API puts in an entry.
     */
    public static function fromEntry(int $status, string $message): VPNDetectionException
    {
        return self::fromResponse(
            new Response($status, [], json_encode(['error' => $message], JSON_THROW_ON_ERROR)),
        );
    }

    /**
     * The failure for an answer whose `cap_reached` member is true (none is today): the error
     * carries the answer as its `result`. Status 200 and never retried, since nothing went wrong
     * in transit.
     */
    public static function capped(Result $result): CapReachedException
    {
        return new CapReachedException($result);
    }

    public static function coerce(#[\SensitiveParameter] mixed $reason): VPNDetectionException
    {
        if ($reason instanceof VPNDetectionException) {
            return $reason;
        }
        if ($reason instanceof Throwable) {
            return new VPNDetectionException(
                ErrorKind::Network, $reason->getMessage(), null, null, $reason,
            );
        }
        return new VPNDetectionException(ErrorKind::Network, self::describe($reason));
    }

    /** A base URL without the user and password in its authority, one with no `//` included. */
    public static function baseWithoutLogin(#[\SensitiveParameter] string $baseUrl): string
    {
        return (string) preg_replace('~^((?:[a-z][a-z0-9+.-]*:)?//)?[^/?#]*@~i', '$1', $baseUrl);
    }

    /**
     * A base URL as `var_dump` shows it. A password pasted unencoded may hold a `/`, `?` or `#`, which
     * leaves its `@` behind the authority: then nothing of the URL is shown.
     */
    public static function shownBase(#[\SensitiveParameter] string $baseUrl): string
    {
        $shown = self::baseWithoutLogin($baseUrl);
        return str_contains($shown, '@') ? '(hidden)' : $shown;
    }

    /** A message naming a URL, without the user and password in it. */
    public static function withoutLogin(#[\SensitiveParameter] string $text): string
    {
        return (string) preg_replace(self::URL_LOGIN, '', $text);
    }

    /**
     * The same failure, built again from the caller's own frames. An exception raised inside a
     * promise records Guzzle's request, and so the API key, among its trace's arguments and under
     * it as the cause, and dumping it printed both.
     */
    public static function scrubbed(#[\SensitiveParameter] VPNDetectionException $e): VPNDetectionException
    {
        if ($e instanceof CapReachedException) {
            return new CapReachedException($e->result);
        }
        if ($e instanceof OauthException) {
            return new ($e::class)($e->errorCode, $e->errorDescription, $e->status, $e->kind);
        }
        return new VPNDetectionException(
            $e->kind,
            self::withoutLogin($e->getMessage()),
            $e->status,
            $e->retryAfterSeconds,
            self::cause($e->getPrevious()),
        );
    }

    /**
     * A download's failure, without its link: Guzzle names the whole URL in a message and keeps it in
     * the request it raises, and a signed link's query is what authorizes the file. The kind, status
     * and reason are kept, with no cause.
     */
    public static function withoutLink(#[\SensitiveParameter] Throwable $e): VPNDetectionException
    {
        if ($e instanceof VPNDetectionException) {
            return new VPNDetectionException(
                $e->kind,
                (string) preg_replace(self::URL_QUERY, '', self::withoutLogin($e->getMessage())),
                $e->status,
                $e->retryAfterSeconds,
            );
        }
        // Guzzle refuses to build a request for a link that is no URL, and repeats it as it came.
        return new VPNDetectionException(
            ErrorKind::ServerError,
            'the download link the API answered with is not a URL that can be fetched',
        );
    }

    /**
     * What stands under a rebuilt failure: a connection failure keeps its class, curl's error number
     * where Guzzle carries one, and a request with no headers, and anything else its class by name.
     * Neither holds a login or a query.
     */
    private static function cause(#[\SensitiveParameter] ?Throwable $previous): ?Throwable
    {
        if ($previous === null) {
            return null;
        }
        $message = (string) preg_replace(self::URL_QUERY, '', self::withoutLogin($previous->getMessage()));
        // Guzzle 7's handler context, which Guzzle 8 has none of. Only curl's number is kept of it.
        $context = method_exists($previous, 'getHandlerContext') ? $previous->getHandlerContext() : [];
        $errno = array_intersect_key($context, ['errno' => null]);
        // Guzzle 8 raises some connection failures, such as a server that never answers, as a
        // NetworkException beside ConnectException.
        if ($previous instanceof ConnectException || $previous instanceof NetworkException) {
            // Guzzle's own classes take these arguments; another's subclass may not.
            $class = str_starts_with($previous::class, 'GuzzleHttp\\') ? $previous::class : ConnectException::class;
            return new $class($message, self::bareRequest($previous->getRequest()), null, $errno);
        }
        // Guzzle 7 raises a refused certificate, a reset connection or an unknown proxy as a
        // RequestException with no response.
        if ($previous instanceof RequestException && $errno !== [] && $previous->getResponse() === null) {
            return new RequestException($message, self::bareRequest($previous->getRequest()), null, null, $errno);
        }
        return new RuntimeException(sprintf('%s: %s', $previous::class, $message));
    }

    /** A request's method and URL alone: no header, login or query. */
    private static function bareRequest(#[\SensitiveParameter] RequestInterface $request): Request
    {
        return new Request($request->getMethod(), $request->getUri()->withUserInfo('')->withQuery(''));
    }

    public static function malformed(
        string $detail,
        ?int $status,
        ?Throwable $previous = null,
    ): VPNDetectionException {
        return new VPNDetectionException(
            ErrorKind::ServerError,
            sprintf('could not read the API response: %s', $detail),
            $status,
            null,
            $previous,
        );
    }

    // The two APIs behind this host answer with different envelopes: the lookup
    // endpoint uses `error`, the database endpoints use `rc`. Both are read here
    // so a caller never has to know which one they hit. An intermediary can also
    // answer with an HTML page carrying no envelope at all.
    private static function messageOf(string $body): ?string
    {
        $decoded = json_decode($body, true);
        if (!is_array($decoded)) {
            return null;
        }
        // An empty `error` says nothing, and hid an `rc` beside it until 4.11.0.
        foreach (['error', 'rc'] as $key) {
            if (isset($decoded[$key]) && is_string($decoded[$key]) && $decoded[$key] !== '') {
                return $decoded[$key];
            }
        }
        return null;
    }

    private static function parseRetryAfter(string $value): ?int
    {
        $value = trim($value);
        if ($value === '') {
            return null;
        }
        if (preg_match('/^\d+$/', $value) === 1) {
            // (int) saturates, so a count past an int reads back as another number and is none.
            return (string) (int) $value === (ltrim($value, '0') ?: '0') ? (int) $value : null;
        }
        // The header also permits an HTTP date, and only that reaches the date
        // parser, which reads English too: `-1` as a time zone an hour away, `x` as
        // one eleven hours away, `tomorrow` and `+1 day`, each a wait the server
        // never asked for. Every form is GMT, asctime's without saying so, so the
        // zone is given rather than taken from the process's default.
        if (preg_match(self::HTTP_DATE, $value, $date) !== 1) {
            return null;
        }
        // Read by its numbers: a day of the week that does not match the date moved it to that day.
        try {
            $when = (new DateTimeImmutable($date[1], new DateTimeZone('UTC')))->getTimestamp();
        } catch (Exception) {
            return null;
        }
        // A day its month lacks (31 Nov, 30 Feb) parses as the next month's, with
        // a warning, and was waited out as that day until 4.11.0.
        $errors = DateTimeImmutable::getLastErrors();
        if ($errors !== false && $errors['warning_count'] > 0) {
            return null;
        }
        return max(0, $when - time());
    }

    private static function describe(mixed $reason): string
    {
        return is_scalar($reason) ? (string) $reason : sprintf('request failed (%s)', get_debug_type($reason));
    }
}
