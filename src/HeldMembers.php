<?php

declare(strict_types=1);

namespace VPNDetection;

/**
 * The member of the AS an answer may leave out, which reads null when it does, and which is still
 * refused when served as null: the spec lets an answer omit it, and gives it no null. A null
 * member of the answer itself, `is_vpn` among them, is refused whatever its name.
 *
 * @internal
 */
final class HeldMembers
{
    /** The member of an `Asn` the answer may leave out, by wire name. */
    public const ASN = 'type';
}
