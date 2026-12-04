<?php

declare(strict_types=1);

namespace VPNDetection;

use DateTimeImmutable;
use VPNDetection\Internal\Model\EntitlementUsage as WireEntitlementUsage;

/** Consumption against your organization's quota, in the current window. */
final class EntitlementUsage
{
    public function __construct(
        /**
         * Requests counted in the current window. The same number a lookup is
         * gated on, and it can lag by a few seconds.
         */
        public readonly int $requests,
        /** What the plan includes. Zero on a plan that includes none. */
        public readonly int $quota,
        /**
         * Where the plan's answers stop: past it, a key is refused with a 429
         * without Retry-After. On the free plan it is the quota. Null means NEVER,
         * which is the normal state of a paid plan with no overage cap and is not
         * the same as zero. Above the quota and below this, requests are served
         * and billed as overage.
         */
        public readonly ?int $hardLimit,
        /** When the current quota's window began. */
        public readonly DateTimeImmutable $windowStart,
        /** When the quota next resets. */
        public readonly DateTimeImmutable $windowEnd,
    ) {
    }

    /** @internal */
    public static function fromWire(WireEntitlementUsage $w): self
    {
        return new self(
            requests: $w->getRequests(),
            quota: $w->getQuota(),
            hardLimit: $w->getHardLimit(),
            windowStart: Dates::required($w->getWindowStart()),
            windowEnd: Dates::required($w->getWindowEnd()),
        );
    }
}
