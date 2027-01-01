<?php

declare(strict_types=1);

namespace VPNDetection\Middleware;

use VPNDetection\Result;

/**
 * Deciding whether an answer is worth blocking.
 *
 * A condition is written in the shape of a `Result` and keyed by the same names it
 * uses, so what you write here reads like what you get back:
 *
 *     ['location' => ['country' => ['CU', 'IR', 'KP']]]
 *     [['isVpn' => true], ['isTor' => true]]
 *     ['isDcproxy' => true, 'dcproxy' => ['hits' => ['gte' => 5]]]
 *     ['isVpn' => true, 'vpn' => ['provider' => 'nordvpn']]
 *
 * A rule on residential proxies or hosting also refuses people on iCloud Private Relay, Apple's
 * service for iPhone and Mac users, whose addresses are often seen as both.
 *
 * A value may be a scalar (equality, strings without regard to case), a LIST meaning
 * any-of, a map of `gte`/`gt`/`lte`/`lt` bounding a number, or a nested condition. A
 * member set to `false` or `null` is ignored entirely - a condition states the
 * positive signals you act on, so there is no way to write "block when this is false",
 * which would otherwise read as blocking everybody.
 *
 * A LIST of conditions at the top level means any one of them blocking is enough.
 */
final class Condition
{
    private const BOUND_KEYS = ['gte', 'gt', 'lte', 'lt'];

    /**
     * Whether an answer satisfies the condition, and should therefore be blocked.
     *
     * @param array<mixed> $condition
     */
    public static function matches(array $condition, Result $result): bool
    {
        foreach (self::asList($condition) as $one) {
            if (self::matchesObject($one, $result, $result, '')) {
                return true;
            }
        }
        return false;
    }

    /**
     * The members a condition names that this answer did not carry: a top-level member, or one
     * inside an object the answer holds, by its path (`location.city`, `vpn.confidence`).
     *
     * A field your plan does not include is absent rather than false, so a condition
     * naming one can never match and the block would silently never fire. A detail
     * object present but empty is a real answer meaning the flag above it is false, so
     * nothing inside one is reported: `vpn` empty is not a plan gap. A populated object
     * carries every member the plan includes, so a member missing there is one.
     *
     * A bogon's answer reports nothing missing: it is synthesized in the widest shape,
     * and a user agent's verdict, which it leaves empty, is no plan gap.
     *
     * @param array<mixed> $condition
     * @return list<string>
     */
    public static function missingMembers(array $condition, Result $result): array
    {
        if ($result->isBogon) {
            return [];
        }
        $missing = [];
        foreach (self::asList($condition) as $one) {
            self::collectMissing($one, $result, '', $missing);
        }
        return $missing;
    }

    /**
     * Refuse a condition that constrains nothing.
     *
     * Ignoring `false` means `['isVpn' => false]` and `[]` have no terms left to
     * satisfy, so they would match every answer and block all traffic. Nobody writes
     * that on purpose, and failing when the middleware is built beats discovering it
     * in production.
     *
     * A bound is refused too when a limit is no number (NaN, text, a bool, a list or an
     * object) or none of its limits is set: every comparison with those is false, so the
     * bound held for every answer carrying the member. A limit of `null` is unset, as it
     * always was.
     *
     * @param array<mixed>|null $condition
     */
    public static function validate(?array $condition): void
    {
        if ($condition === null) {
            return;
        }
        foreach (self::asList($condition) as $one) {
            if (self::constraintCount($one) === 0) {
                throw new \InvalidArgumentException(
                    'vpndetection: block condition constrains nothing, which would block every '
                    . 'request; a member set to false or null is ignored, so state the positive '
                    . 'signals you act on'
                );
            }
            // A flag named with no value, or a list in a list, cannot be read as a condition.
            if (!is_array($one) || self::isList($one)) {
                throw new \InvalidArgumentException(
                    "vpndetection: each entry of a list of block conditions must be a condition, "
                    . "such as ['isVpn' => true]"
                );
            }
        }
        self::checkBounds($condition, 'blockCondition');
    }

    /** Refuse a bound whose limit no answer can be compared with, naming it by its path. */
    private static function checkBounds(mixed $condition, string $path): void
    {
        if (!is_array($condition)) {
            return;
        }
        if (self::isBound($condition)) {
            $set = 0;
            foreach ($condition as $name => $limit) {
                if ($limit === null) {
                    continue;
                }
                if ((!is_int($limit) && !is_float($limit)) || (is_float($limit) && is_nan($limit))) {
                    $got = is_float($limit) ? 'NAN' : get_debug_type($limit);
                    throw new \InvalidArgumentException(
                        "vpndetection: {$path}.{$name} must be a number, got {$got}"
                    );
                }
                $set++;
            }
            if ($set === 0) {
                throw new \InvalidArgumentException(
                    "vpndetection: {$path} is a bound with no limit: give gte, gt, lte or lt a number"
                );
            }
            return;
        }
        $isList = self::isList($condition);
        foreach ($condition as $member => $want) {
            self::checkBounds($want, $isList ? $path : "{$path}.{$member}");
        }
    }

    /** How many leaf constraints a condition actually carries. */
    public static function constraintCount(mixed $condition): int
    {
        if ($condition === null || $condition === false) {
            return 0;
        }
        if (is_array($condition)) {
            if (self::isBound($condition)) {
                return 1;
            }
            $n = 0;
            foreach ($condition as $entry) {
                $n += self::constraintCount($entry);
            }
            return $n;
        }
        return 1;
    }

    /**
     * array_filter() keeps the original keys. Only a string key can name a field.
     *
     * @param array<mixed> $entries
     */
    private static function isList(array $entries): bool
    {
        if (array_is_list($entries)) {
            return true;
        }
        foreach ($entries as $key => $_) {
            if (is_string($key)) {
                return false;
            }
        }
        return true;
    }

    /**
     * @param array<mixed> $condition
     * @return list<array<string, mixed>>
     */
    private static function asList(array $condition): array
    {
        if ($condition !== [] && self::isList($condition)) {
            /** @var list<array<string, mixed>> */
            return array_values($condition);
        }
        /** @var array<string, mixed> $condition */
        return [$condition];
    }

    /**
     * @param array<mixed> $condition
     * @param list<string> $missing
     */
    private static function collectMissing(array $condition, object $value, string $prefix, array &$missing): void
    {
        foreach ($condition as $member => $want) {
            if (self::constraintCount($want) === 0) {
                continue;
            }
            $path = $prefix . $member;
            $got = property_exists($value, (string) $member) ? $value->{$member} : null;
            if ($got === null) {
                if (!in_array($path, $missing, true)) {
                    $missing[] = $path;
                }
                continue;
            }
            if (is_array($want) && !self::isList($want) && !self::isBound($want)) {
                // A nested condition over a number, a string or a flag, such as a misspelled
                // `gtee` for `gte`, can never match, so each of its members is reported.
                $inside = is_scalar($got) ? new \stdClass() : (self::populated($got) ? $got : null);
                if ($inside !== null) {
                    self::collectMissing($want, $inside, "{$path}.", $missing);
                }
            }
        }
    }

    /**
     * Whether a member is an object holding at least one property: an empty detail
     * object is the answer under a false flag, never a plan gap.
     */
    private static function populated(mixed $value): bool
    {
        if (!is_object($value)) {
            return false;
        }
        foreach (get_object_vars($value) as $property) {
            if ($property !== null) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param array<string, mixed> $condition
     * @param string $prefix The path of `$value` in the result, `asn.` for the AS.
     */
    private static function matchesObject(array $condition, object $value, Result $root, string $prefix): bool
    {
        foreach ($condition as $member => $want) {
            if (self::constraintCount($want) === 0) {
                continue;
            }
            $path = $prefix . $member;
            $got = property_exists($value, (string) $member) ? $value->{$member} : null;
            if (!self::matchesValue($want, $got, $root, $path)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Whether one value satisfies one want.
     *
     * An ABSENT member arrives here as null, which is exactly what "not in your plan"
     * looks like. Every branch below must therefore reject it, which is what makes an
     * unserved member fail a match rather than pass it.
     */
    private static function matchesValue(mixed $want, mixed $got, Result $root, string $path): bool
    {
        // A member the answer holds as a list matches when any one element does, so an
        // object term must match a single element whole and an empty list matches nothing.
        if (is_array($got) && array_is_list($got)) {
            foreach ($got as $element) {
                if (self::matchesValue($want, $element, $root, $path)) {
                    return true;
                }
            }
            return false;
        }
        if (is_array($want)) {
            if (self::isBound($want)) {
                return self::matchesBound($want, $got);
            }
            if (self::isList($want)) {
                foreach ($want as $entry) {
                    // One that names nothing is ignored, as a member is: `null` matched an absent member.
                    if (self::constraintCount($entry) === 0) {
                        continue;
                    }
                    if (self::matchesValue($entry, $got, $root, $path)) {
                        return true;
                    }
                }
                return false;
            }
            /** @var array<string, mixed> $want */
            return is_object($got) && self::matchesObject($want, $got, $root, "{$path}.");
        }
        if (is_string($want)) {
            // Providers are lowercase slugs on the wire and a caller should not have
            // to know that, so a string compares without case.
            return is_string($got) && strcasecmp($want, $got) === 0;
        }
        if (is_bool($want)) {
            return $want === $got;
        }
        if (is_int($want) || is_float($want)) {
            return (is_int($got) || is_float($got)) && $want == $got;
        }
        return $want === $got;
    }

    /** @param array<string, mixed> $bound */
    private static function matchesBound(array $bound, mixed $got): bool
    {
        if (!is_int($got) && !is_float($got)) {
            return false;
        }
        if (isset($bound['gte']) && $got < $bound['gte']) {
            return false;
        }
        if (isset($bound['gt']) && $got <= $bound['gt']) {
            return false;
        }
        if (isset($bound['lte']) && $got > $bound['lte']) {
            return false;
        }
        return !(isset($bound['lt']) && $got >= $bound['lt']);
    }

    /** @param array<mixed> $value */
    private static function isBound(array $value): bool
    {
        return $value !== [] && array_diff(array_keys($value), self::BOUND_KEYS) === [];
    }
}
