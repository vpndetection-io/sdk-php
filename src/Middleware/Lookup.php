<?php

declare(strict_types=1);

namespace VPNDetection\Middleware;

use VPNDetection\Result;
use VPNDetection\VPNDetectionException;

/** What a middleware attached to the request, whether or not it succeeded. */
final class Lookup
{
    public function __construct(
        /** Whether the condition matched. Always false when no condition was configured. */
        public readonly bool $blocked,
        /** The address that was classified, as the selector resolved it. */
        public readonly ?string $ip = null,
        /** The answer. Null when the lookup failed. */
        public readonly ?Result $result = null,
        /** Why the lookup failed. Null when it succeeded. */
        public readonly ?VPNDetectionException $error = null,
        /**
         * Whether a crawler's `User-Agent` was kept off the lookup, whether or not the lookup
         * succeeded: `allowBots` is on, the address is public and the request's agent named a
         * crawler, but that address had already sent `Core::MAX_AGENTS_PER_ADDRESS` others, or
         * the name sits past the first 1,024 bytes, which are all that is ever sent.
         *
         * Such an answer carries no `userAgent`, the same as one on a plan that does not include
         * the verdict. A caller that acts on the verdict, say to refuse forged crawlers, reads
         * this first: when it is true the request's crawler is unverified, so don't take the
         * missing verdict to mean your plan has none.
         */
        public readonly bool $agentWithheld = false,
    ) {
    }
}
