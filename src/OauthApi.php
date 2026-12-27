<?php

declare(strict_types=1);

namespace VPNDetection;

use Closure;
use GuzzleHttp\Psr7\Request;
use InvalidArgumentException;
use Psr\Http\Message\ResponseInterface;

/**
 * Signs a person in on their own machine with the OAuth device flow, so a
 * program can be handed one of their API keys instead of asking them to paste
 * it, or through a browser redirect with the authorization code flow. Reached
 * as `$client->oauth`.
 *
 * Every call takes a client ID. Only a client VPNDetection registered, such as its CLI, can use the
 * device flow. Any other app uses the authorization code flow, and its client ID is the https URL of
 * a client metadata document it serves, or the ID that registering returns.
 * None of these requests carries the client's API key, and none needs one. Each
 * takes `['timeout' => seconds]`, bounding each request it sends.
 */
final class OauthApi
{
    private const DEVICE_CODE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';

    private const METADATA = [
        'issuer' => ['string', true],
        'authorization_endpoint' => ['string', true],
        'token_endpoint' => ['string', true],
        'device_authorization_endpoint' => ['string', false],
        'revocation_endpoint' => ['string', false],
        'scopes_supported' => ['list', false],
        'response_types_supported' => ['list', false],
        'grant_types_supported' => ['list', false],
        'code_challenge_methods_supported' => ['list', false],
        'token_endpoint_auth_methods_supported' => ['list', false],
        'authorization_response_iss_parameter_supported' => ['bool', false],
        'client_id_metadata_document_supported' => ['bool', false],
        'registration_endpoint' => ['string', false],
        'service_documentation' => ['string', false],
    ];

    private const DEVICE_AUTHORIZATION = [
        'device_code' => ['string', true],
        'user_code' => ['string', true],
        'verification_uri' => ['string', true],
        'verification_uri_complete' => ['string', false],
        'expires_in' => ['int', true],
        'interval' => ['int', true],
    ];

    private const TOKEN_RESPONSE = [
        'access_token' => ['string', true],
        'token_type' => ['string', true],
        'expires_in' => ['int', true],
        'refresh_token' => ['string', false],
        'scope' => ['string', false],
        'mslm:apikey_id' => ['string', false],
        'mslm:apikey' => ['string', false],
    ];

    private const CLIENT_REGISTRATION = [
        'client_id' => ['string', true],
        'client_id_issued_at' => ['int', true],
        'client_name' => ['string', true],
        'redirect_uris' => ['list', true],
        'grant_types' => ['list', false],
        'response_types' => ['list', false],
        'token_endpoint_auth_method' => ['string', true],
        'scope' => ['string', false],
    ];

    /** The longest part of one poll wait handed to time_nanosleep, in seconds. */
    private const LONGEST_SLEEP = 2_147_483_647;

    /** @var Closure(): float Monotonic seconds, for the poll's deadline. */
    private Closure $now;

    /** @var Closure(float): void The poll's wait, in seconds. Replaced together with `$now` in tests. */
    private Closure $sleep;

    /** Held where no dump shows it, since it may carry a login. */
    private readonly \SensitiveParameterValue $baseUrl;

    /** @internal Built by `Client`. */
    public function __construct(
        private readonly Transport $transport,
        #[\SensitiveParameter] string $baseUrl,
        private readonly string $userAgent,
        /** Whether the client's base URL is no URL, so `$baseUrl` only stands in for it. */
        private readonly bool $unusable = false,
    ) {
        $this->baseUrl = new \SensitiveParameterValue($baseUrl);
        $this->now = static fn (): float => hrtime(true) / 1e9;
        // sleep() and usleep() wrap past 2**32 of their unit (measured on 8.3:
        // sleep(4294967297) returns after 1 s), and (int) of a float past
        // PHP_INT_MAX is negative, which time_nanosleep refuses with a ValueError.
        // So the wait goes to time_nanosleep in parts no part of which overflows.
        // A handled signal ends time_nanosleep early, so what is left is counted from an end
        // taken before the first part: the handler's own time is part of the wait.
        $this->sleep = static function (float $seconds): void {
            $end = hrtime(true) / 1e9 + $seconds;
            do {
                $part = min($seconds, self::LONGEST_SLEEP);
                $whole = (int) $part;
                time_nanosleep($whole, (int) (($part - $whole) * 1e9));
                $seconds = $end - hrtime(true) / 1e9;
            } while ($seconds > 0);
        };
    }

    /**
     * @param array{timeout?: float} $options
     * @throws VPNDetectionException
     */
    public function metadata(array $options = []): OauthMetadata
    {
        CallOptions::assert($options, ['timeout']);
        $request = new Request('GET', $this->url('/.well-known/oauth-authorization-server'), [
            'Accept' => 'application/json',
            'User-Agent' => $this->userAgent,
        ]);
        $m = $this->fetch($request, self::METADATA, $options);
        return new OauthMetadata(
            issuer: $m['issuer'],
            authorizationEndpoint: $m['authorization_endpoint'],
            tokenEndpoint: $m['token_endpoint'],
            deviceAuthorizationEndpoint: $m['device_authorization_endpoint'] ?? null,
            revocationEndpoint: $m['revocation_endpoint'] ?? null,
            scopesSupported: $m['scopes_supported'] ?? null,
            responseTypesSupported: $m['response_types_supported'] ?? null,
            grantTypesSupported: $m['grant_types_supported'] ?? null,
            codeChallengeMethodsSupported: $m['code_challenge_methods_supported'] ?? null,
            tokenEndpointAuthMethodsSupported: $m['token_endpoint_auth_methods_supported'] ?? null,
            authorizationResponseIssParameterSupported:
                $m['authorization_response_iss_parameter_supported'] ?? null,
            serviceDocumentation: $m['service_documentation'] ?? null,
            clientIdMetadataDocumentSupported: $m['client_id_metadata_document_supported'] ?? null,
            registrationEndpoint: $m['registration_endpoint'] ?? null,
        );
    }

    /**
     * Start a device sign-in: show the person `userCode` and `verificationUri`,
     * then hand the answer to `pollDeviceToken`. It consumes nothing, so it is
     * retried like a lookup; a refusal such as `slow_down` is an `OauthException`.
     *
     * @param array{scope?: string, resource?: string, timeout?: float} $options `scope` is
     *        space-delimited and sent as given; the server narrows it to what the client may ask for.
     * @throws VPNDetectionException
     */
    public function deviceAuthorization(string $clientId, array $options = []): DeviceAuthorization
    {
        CallOptions::assert($options, ['scope', 'resource', 'timeout']);
        $form = ['client_id' => $clientId];
        foreach (['scope', 'resource'] as $name) {
            if (isset($options[$name]) && !is_string($options[$name])) {
                throw new InvalidArgumentException("{$name} must be a string");
            }
            // Left out when not given, never sent empty.
            if (($options[$name] ?? '') !== '') {
                $form[$name] = $options[$name];
            }
        }
        $m = $this->fetch($this->form('/oauth/device_authorization', $form), self::DEVICE_AUTHORIZATION, $options);
        return new DeviceAuthorization(
            deviceCode: $m['device_code'],
            userCode: $m['user_code'],
            verificationUri: $m['verification_uri'],
            expiresIn: $m['expires_in'],
            interval: $m['interval'],
            verificationUriComplete: $m['verification_uri_complete'] ?? null,
        );
    }

    /**
     * Ask once whether the person has approved a device sign-in. Until they do,
     * it throws an `OauthException` coded `authorization_pending`;
     * `pollDeviceToken` is the loop around it.
     *
     * Never retried: an approved code is spent by the answer carrying the tokens,
     * so a retry after a lost response could only lose them.
     *
     * @param array{timeout?: float} $options
     * @throws VPNDetectionException
     */
    public function exchangeDeviceCode(
        string $clientId,
        #[\SensitiveParameter] string $deviceCode,
        array $options = [],
    ): TokenResponse {
        CallOptions::assert($options, ['timeout']);
        return $this->exchangeDevice($clientId, $deviceCode, $options);
    }

    /**
     * Trade a refresh token for a new pair. The old one is spent whatever happens
     * next, so this is never retried. A refresh names the key the person picked
     * (`apikeyId`) but never reveals it again (`apikey`).
     *
     * @param array{timeout?: float} $options
     * @throws VPNDetectionException
     */
    public function exchangeRefreshToken(
        string $clientId,
        #[\SensitiveParameter] string $refreshToken,
        array $options = [],
    ): TokenResponse {
        CallOptions::assert($options, ['timeout']);
        return $this->exchange([
            'grant_type' => 'refresh_token',
            'refresh_token' => $refreshToken,
            'client_id' => $clientId,
        ], $options);
    }

    /**
     * Trade the `code` a sign-in's redirect brought back for tokens.
     * `$codeVerifier` is the PKCE verifier whose challenge went into the
     * authorization URL, and `$redirectUri` that URL's, exactly.
     *
     * Never retried: the server spends the code on first read, before it checks
     * the verifier, so a retry could only be refused.
     *
     * @param array{timeout?: float} $options
     * @throws VPNDetectionException
     */
    public function exchangeAuthorizationCode(
        string $clientId,
        #[\SensitiveParameter] string $code,
        #[\SensitiveParameter] string $codeVerifier,
        string $redirectUri,
        array $options = [],
    ): TokenResponse {
        CallOptions::assert($options, ['timeout']);
        return $this->exchange([
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $redirectUri,
            'client_id' => $clientId,
            'code_verifier' => $codeVerifier,
        ], $options);
    }

    /**
     * The URL to open in the person's browser for the authorization code flow.
     * Makes no request. Once they decide, the server redirects to `$redirectUri`
     * with a `code` for `exchangeAuthorizationCode` (and `state`, when one was
     * given), or with an `error`.
     *
     * A user and password in the client's base URL are left out of it, and a base URL that is no
     * URL is refused.
     *
     * Every value is percent-encoded over UTF-8 with only A-Z a-z 0-9 - . _ ~
     * left literal, so a space is %20 and never +. An option given empty is left
     * out; a required value that is empty or not UTF-8 is refused.
     *
     * @param array{scope?: string, state?: string, resource?: string} $options `state` comes back
     *        on the redirect unchanged, so the caller can tell the answer is to its own request.
     * @throws InvalidArgumentException
     */
    public function authorizationUrl(
        string $clientId,
        string $redirectUri,
        string $codeChallenge,
        array $options = [],
    ): string {
        CallOptions::assert($options, ['scope', 'state', 'resource']);
        if ($this->unusable) {
            throw new InvalidArgumentException('the base URL is not a valid URL');
        }
        $params = [
            'response_type' => 'code',
            'client_id' => $clientId,
            'redirect_uri' => $redirectUri,
            'code_challenge' => $codeChallenge,
            'code_challenge_method' => 'S256',
        ];
        foreach (['client_id', 'redirect_uri', 'code_challenge'] as $name) {
            if ($params[$name] === '') {
                throw new InvalidArgumentException("{$name} must not be empty");
            }
        }
        foreach (['scope', 'state', 'resource'] as $name) {
            if (isset($options[$name]) && !is_string($options[$name])) {
                throw new InvalidArgumentException("{$name} must be a string");
            }
            if (($options[$name] ?? '') !== '') {
                $params[$name] = $options[$name];
            }
        }
        $query = [];
        foreach ($params as $name => $value) {
            if (preg_match('//u', $value) !== 1) {
                throw new InvalidArgumentException("{$name} is not valid UTF-8");
            }
            $query[] = $name . '=' . rawurlencode($value);
        }
        // The person's browser opens this, so a login in the base URL is left out of it.
        return Errors::baseWithoutLogin($this->baseUrl->getValue()) . '/oauth/authorize?' . implode('&', $query);
    }

    /**
     * Register a client for the authorization code flow, for an app that cannot
     * serve a Client ID Metadata Document, and get its `clientId`.
     *
     * Each redirect URI must be https on a public host name, or http on a
     * loopback address, which then matches on any port; the server refuses any
     * other with an `OauthException` coded `invalid_redirect_uri`. Nothing is
     * kept until a person approves the client, so registering again costs
     * nothing, and this is retried like a lookup.
     *
     * @param list<string> $redirectUris At least one; an empty one, or one that
     *        is not UTF-8, is refused before anything is sent.
     * @param array{clientName?: string, timeout?: float} $options `clientName` is shown to the
     *        person as the client's own claim, and left out when empty.
     * @throws VPNDetectionException
     */
    public function register(array $redirectUris, array $options = []): ClientRegistration
    {
        CallOptions::assert($options, ['clientName', 'timeout']);
        if ($redirectUris === [] || !array_is_list($redirectUris)) {
            throw new InvalidArgumentException('redirectUris must list at least one URI');
        }
        foreach ($redirectUris as $i => $uri) {
            if (!is_string($uri) || $uri === '' || preg_match('//u', $uri) !== 1) {
                throw new InvalidArgumentException("redirectUris[{$i}] must be a non-empty UTF-8 string");
            }
        }
        $body = ['redirect_uris' => $redirectUris];
        $name = $options['clientName'] ?? '';
        if (!is_string($name) || preg_match('//u', $name) !== 1) {
            throw new InvalidArgumentException('clientName must be a UTF-8 string');
        }
        if ($name !== '') {
            $body['client_name'] = $name;
        }
        $request = new Request(
            'POST',
            $this->url('/oauth/register'),
            [
                'Accept' => 'application/json',
                'Content-Type' => 'application/json',
                'User-Agent' => $this->userAgent,
            ],
            json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
        );
        $m = $this->fetch($request, self::CLIENT_REGISTRATION, $options);
        return new ClientRegistration(
            clientId: $m['client_id'],
            clientIdIssuedAt: $m['client_id_issued_at'],
            clientName: $m['client_name'],
            redirectUris: $m['redirect_uris'],
            tokenEndpointAuthMethod: $m['token_endpoint_auth_method'],
            grantTypes: $m['grant_types'] ?? null,
            responseTypes: $m['response_types'] ?? null,
            scope: $m['scope'] ?? null,
        );
    }

    /** A fresh PKCE pair for one sign-in, from 32 bytes of `random_bytes`. */
    public function createPkce(): Pkce
    {
        $verifier = self::base64url(random_bytes(32));
        return new Pkce($verifier, $this->pkceChallenge($verifier));
    }

    /** The `S256` challenge for a PKCE verifier: its SHA-256, as unpadded base64url. */
    public function pkceChallenge(#[\SensitiveParameter] string $verifier): string
    {
        return self::base64url(hash('sha256', $verifier, true));
    }

    private static function base64url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /**
     * End a token. A refresh token ends the whole sign-in and every token it
     * issued, which is how a program signs the machine out; an access token ends
     * only itself. The server answers the same for any token, known or not.
     *
     * @param array{timeout?: float} $options
     * @throws VPNDetectionException
     */
    public function revoke(string $clientId, #[\SensitiveParameter] string $token, array $options = []): void
    {
        CallOptions::assert($options, ['timeout']);
        $form = ['token' => $token, 'client_id' => $clientId];
        // A redirect is not followed, so only a 2xx says the token is gone: a 301 to https read as done.
        $this->send($this->form('/oauth/revoke', $form), null, $options, static function (
            ResponseInterface $response,
        ): ResponseInterface {
            if ($response->getStatusCode() >= 300) {
                throw Errors::malformed('expected a 2xx status', $response->getStatusCode());
            }
            return $response;
        });
    }

    /**
     * Wait for the person to approve a device sign-in, and return its tokens.
     *
     * Waits `$device->interval` seconds (5 when that is below 1) before EVERY
     * request, the first included, and 5 more for the rest of the call each time
     * the server answers `slow_down`, but never past `$device->expiresIn`: a wait
     * that would end later ends then. Ends at the first answer that is neither: a
     * denial throws `OauthAccessDeniedException`, a code that ran out
     * `OauthExpiredTokenException` - as does outliving `$device->expiresIn`,
     * counted from this call, with no status - and any other failure as it came.
     * PHP has no cancellation handle, so this blocks until one of those.
     *
     * @param array{timeout?: float} $options The timeout bounds each request, never the poll.
     * @throws VPNDetectionException
     */
    public function pollDeviceToken(
        string $clientId,
        #[\SensitiveParameter] DeviceAuthorization $device,
        array $options = [],
    ): TokenResponse {
        CallOptions::assert($options, ['timeout']);
        $interval = $device->interval >= 1 ? $device->interval : 5;
        $deadline = ($this->now)() + $device->expiresIn;
        while (true) {
            // Never past the deadline: an interval that would end after it, served
            // that way or widened by slow_down, sleeps only the time left, and the
            // local expiry follows with no request sent.
            $left = $deadline - ($this->now)();
            ($this->sleep)((float) min($interval, max($left, 0.0)));
            // A wait that ran to the deadline ends the poll on its own: a timer can wake
            // early, and the clock would then let one request more out at the deadline.
            if ($left <= $interval || ($this->now)() >= $deadline) {
                throw new OauthExpiredTokenException('expired_token');
            }
            try {
                return $this->exchangeDevice($clientId, $device->deviceCode, $options);
            } catch (OauthException $e) {
                // RFC 8628: slow_down widens the interval for every later request, not just the next.
                if ($e->errorCode === 'slow_down') {
                    $interval += 5;
                } elseif ($e->errorCode !== 'authorization_pending') {
                    throw $e;
                }
            }
        }
    }

    /** @param array{timeout?: float} $options */
    private function exchangeDevice(
        string $clientId,
        #[\SensitiveParameter] string $deviceCode,
        array $options,
    ): TokenResponse
    {
        return $this->exchange([
            'grant_type' => self::DEVICE_CODE_GRANT,
            'device_code' => $deviceCode,
            'client_id' => $clientId,
        ], $options);
    }

    /**
     * @param array<string, string> $form
     * @param array{timeout?: float} $options
     */
    private function exchange(#[\SensitiveParameter] array $form, array $options): TokenResponse
    {
        // Read inside the call: a failure to read it would otherwise record the tokens in its trace.
        $m = $this->fetch($this->form('/oauth/token', $form), self::TOKEN_RESPONSE, $options, 0);
        return new TokenResponse(
            accessToken: $m['access_token'],
            tokenType: $m['token_type'],
            expiresIn: $m['expires_in'],
            refreshToken: $m['refresh_token'] ?? null,
            scope: $m['scope'] ?? null,
            apikeyId: $m['mslm:apikey_id'] ?? null,
            apikey: $m['mslm:apikey'] ?? null,
        );
    }

    /**
     * Built here rather than through the generated `AuthorizationApi`, whose send
     * path sets no timeout.
     *
     * @param array<string, string> $fields
     */
    private function form(string $path, #[\SensitiveParameter] array $fields): Request
    {
        return new Request(
            'POST',
            $this->url($path),
            [
                'Accept' => 'application/json',
                'Content-Type' => 'application/x-www-form-urlencoded',
                'User-Agent' => $this->userAgent,
            ],
            // RFC 3986 encoding sends a `+` in a value as %2B, where a raw one would arrive as a space.
            http_build_query($fields, '', '&', PHP_QUERY_RFC3986),
        );
    }

    /**
     * A call that consumes nothing, under the client's retries. Each attempt is
     * the request AND the read of its answer, so a 2xx without the members the
     * call returns is retried like a 5xx, its status kept: read after the
     * transport had spent the retries, an HTML 200 was one request (4.6.0,
     * measured 2026-10-15).
     *
     * @param array<string, array{string, bool}> $members
     * @param array{timeout?: float} $options
     * @return array<string, mixed>
     */
    private function fetch(
        #[\SensitiveParameter] Request $request,
        array $members,
        array $options,
        ?int $retries = null,
    ): array {
        return $this->transport->await($this->transport->sendAsync(
            $request,
            $retries,
            CallOptions::timeout($options),
            self::refusal(...),
            static fn (ResponseInterface $response): array => self::members($response, $members),
        ));
    }

    /** @param array{timeout?: float} $options */
    private function send(
        #[\SensitiveParameter] Request $request,
        ?int $retries,
        array $options,
        ?Closure $read = null,
    ): ResponseInterface {
        return $this->transport->await($this->transport->sendAsync(
            $request, $retries, CallOptions::timeout($options), self::refusal(...), $read,
        ));
    }

    private function url(string $path): string
    {
        return $this->baseUrl->getValue() . $path;
    }

    /**
     * Only a 4xx whose body is a JSON object with a STRING `error` is an OAuth
     * refusal. Every 5xx, whatever it says, is the server failing, and is retried
     * wherever the operation retries.
     */
    private static function refusal(ResponseInterface $response): VPNDetectionException
    {
        $error = Errors::fromResponse($response);
        $status = $response->getStatusCode();
        if ($status >= 500) {
            return $error;
        }
        $body = json_decode((string) $response->getBody(), true);
        if (!is_array($body) || !is_string($body['error'] ?? null)) {
            return $error;
        }
        $description = $body['error_description'] ?? null;
        return OauthException::from(
            $body['error'],
            is_string($description) ? $description : null,
            $status,
            $error->kind,
        );
    }

    /**
     * The declared members that are present, each checked against its type, so
     * an absent one stays absent and an empty `scope` stays present. Anything
     * else the server sends is dropped.
     *
     * @param array<string, array{string, bool}> $members
     * @return array<string, mixed>
     */
    private static function members(ResponseInterface $response, array $members): array
    {
        $status = $response->getStatusCode();
        $text = (string) $response->getBody();
        $body = Transport::toArray($text, $status);
        // PHP's arrays read `{}` as an empty list, so a list is told from an object on a second read.
        $objects = (array) json_decode($text);
        $present = [];
        foreach ($members as $name => [$type, $required]) {
            $value = $body[$name] ?? null;
            if ($value === null) {
                if ($required) {
                    throw Errors::malformed("the answer carried no {$name}", $status);
                }
                continue;
            }
            $valid = match ($type) {
                'string' => is_string($value),
                'int' => is_int($value),
                'bool' => is_bool($value),
                'list' => is_array($objects[$name] ?? null) && array_filter($value, is_string(...)) === $value,
            };
            if (!$valid) {
                throw Errors::malformed("the answer's {$name} is not a {$type}", $status);
            }
            $present[$name] = $value;
        }
        return $present;
    }
}
