<?php

declare(strict_types=1);

namespace VPNDetection;

/**
 * The lookup members an answer may leave out, which read null when it does (the AS's `type` in
 * `Asn`, `is_vpn` in `Result`), and which are still refused when served as null: the spec lets an
 * answer omit each, and gives neither a null.
 *
 * @internal
 */
final class HeldMembers
{
    /** The member of an `Asn` the answer may leave out, by wire name. */
    public const ASN = 'type';

    /** The member of a `Result` the answer may leave out, by wire name. */
    public const IS_VPN = 'is_vpn';
}
