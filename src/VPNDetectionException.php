<?php

declare(strict_types=1);

namespace VPNDetection;

use RuntimeException;
use Throwable;

/**
 * Every failure the library reports.
 *
 * Unchecked, so a lookup drops into a callback or an array_map without a wrapper.
 * Not final: an OAuth refusal is one of these too, so a catch-all still catches
 * it.
 */
class VPNDetectionException extends RuntimeException
{
    public function __construct(
        public readonly ErrorKind $kind,
        string $message,
        public readonly ?int $status = null,
        public readonly ?int $retryAfterSeconds = null,
        ?Throwable $previous = null,
        /**
         * The answer a capped lookup came back with, on the `CapReachedException` raised for
         * one: the basics, which a catch can still use. Null on every other failure.
         */
        public readonly ?Result $result = null,
    ) {
        parent::__construct($message, $status ?? 0, $previous);
    }

    /** Whether retrying this exact request could succeed. */
    public function isRetryable(): bool
    {
        return $this->kind === ErrorKind::RateLimited
            || $this->kind === ErrorKind::ServerError
            || $this->kind === ErrorKind::Network;
    }
}
