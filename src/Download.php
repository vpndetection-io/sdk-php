<?php

declare(strict_types=1);

namespace VPNDetection;

use DateTimeImmutable;
use VPNDetection\Internal\Model\Download as WireDownload;

/** One download attempt your organization made. */
final class Download
{
    public function __construct(
        public readonly string $datasetId,
        public readonly string $format,
        /** `ok`, `unauthorized`, `denied`, `expired`, `unknown` or `unavailable`. */
        public readonly string $outcome,
        public readonly ?int $bytes,
        public readonly DateTimeImmutable $created,
        /** Whether the dataset is an Open one, free under CC BY-SA 4.0. */
        public readonly bool $open = false,
        /** The evaluation sample rather than the database itself. */
        public readonly bool $sample = false,
        public readonly ?int $httpStatus = null,
        /** The key that made the request. Null when it could not be resolved. */
        public readonly ?string $apiKeyId = null,
        public readonly ?string $clientIp = null,
        public readonly ?string $userAgent = null,
    ) {
    }

    /** @internal */
    public static function fromWire(WireDownload $w): self
    {
        return new self(
            datasetId: $w->getDatasetId(),
            format: $w->getFormat(),
            outcome: $w->getOutcome(),
            bytes: $w->getBytes(),
            created: Dates::required($w->getCreated()),
            open: $w->getOpen(),
            sample: $w->getSample(),
            httpStatus: $w->getHttpStatus(),
            apiKeyId: $w->getApikeyId(),
            clientIp: $w->getClientIp(),
            userAgent: $w->getUserAgent(),
        );
    }
}
