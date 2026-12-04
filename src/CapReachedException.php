<?php

declare(strict_types=1);

namespace VPNDetection;

/**
 * An answer with `cap_reached` true (none is today): the API answers a spent quota with a `429`,
 * which is raised as `QuotaExceeded` with no result.
 *
 * Its kind is `QuotaExceeded`, which is never retried, and `$result` is the answer the call would
 * have returned, so an integration never runs on without the fields it was built on. A lookup
 * raises it whether the answer is fresh or from the cache; a batch carries it as that address's
 * value. The status is the 200 the API answered with.
 *
 * Catch `VPNDetectionException` and test `$e->kind === ErrorKind::QuotaExceeded` to take this and
 * a `429` spent quota alike, which carries no `$result`. Here `$result` is never null, though
 * the base declares it nullable, and PHP lets no subclass narrow a property's type.
 */
final class CapReachedException extends VPNDetectionException
{
    public const MESSAGE = "the organization's lookups with every field are used; this answer has the basics";

    /** @param Result $result The answer, as the call returns one. */
    public function __construct(Result $result)
    {
        parent::__construct(ErrorKind::QuotaExceeded, self::MESSAGE, 200, result: $result);
    }
}
