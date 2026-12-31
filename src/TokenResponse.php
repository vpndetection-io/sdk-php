<?php

declare(strict_types=1);

namespace VPNDetection;

/**
 * What a completed sign-in or a refresh hands back.
 *
 * `$apikeyId` is set when the person picked one of their API keys and may still
 * read it back. `$apikey`, the key itself, also needs a sign-in rather than a
 * refresh and a key whose secret can be shown again, so `$apikeyId` without
 * `$apikey` is normal.
 */
final class TokenResponse
{
    public function __construct(
        #[\SensitiveParameter]
        public readonly string $accessToken,
        /** Always `Bearer`. */
        public readonly string $tokenType,
        /** Seconds until the access token expires. */
        public readonly int $expiresIn,
        /** Spent by the refresh that presents it, so keep the one each refresh returns. */
        #[\SensitiveParameter]
        public readonly ?string $refreshToken = null,
        /** The scopes granted, space-delimited. An empty string is present, not absent. */
        public readonly ?string $scope = null,
        public readonly ?string $apikeyId = null,
        #[\SensitiveParameter]
        public readonly ?string $apikey = null,
    ) {
    }

    /**
     * What `var_dump` and `print_r` show: no token and no API key.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return array_merge(get_object_vars($this), [
            'accessToken' => '(hidden)',
            'refreshToken' => $this->refreshToken === null ? null : '(hidden)',
            'apikey' => $this->apikey === null ? null : '(hidden)',
        ]);
    }
}
