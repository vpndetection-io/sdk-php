<?php

declare(strict_types=1);

namespace VPNDetection;

/**
 * The lookup members held at their plain type until the next major, though an answer may leave
 * them out: the AS's `type` (`Asn`), which reads `''` where the free plan's answer has none, and
 * `is_vpn` (`Result`), which reads `false` on a free key's answer past its organization's full
 * answers for the day. One served as null is still refused.
 *
 * @internal
 */
final class HeldMembers
{
    /** The member of an `Asn` the answer may leave out, by wire name. */
    public const ASN = 'type';

    /** The member of a `Result` the answer may leave out, by wire name. */
    public const IS_VPN = 'is_vpn';

    /** The path of `is_vpn` in a condition, which names the result's own member. */
    public const IS_VPN_PATH = 'isVpn';

    /**
     * Whether a member held at its plain type was left out of the answer the result was read
     * from, by its path in a condition (`asn.type`, `isVpn`). A result with no wire answer behind
     * it (`raw` empty: a bogon answered locally) carries every member, so none is unserved.
     */
    public static function unserved(Result $result, string $path): bool
    {
        if ($result->raw === []) {
            return false;
        }
        if ($path === self::IS_VPN_PATH) {
            return !array_key_exists(self::IS_VPN, $result->raw);
        }
        if ($path !== 'asn.' . self::ASN) {
            return false;
        }
        $asn = $result->raw['asn'] ?? null;
        return is_array($asn) && !array_key_exists(self::ASN, $asn);
    }
}
