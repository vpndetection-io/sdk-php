<?php

declare(strict_types=1);

namespace VPNDetection;

use DateTimeImmutable;
use VPNDetection\Internal\Model\Database as WireDatabase;

/**
 * One dataset FAMILY, with your organization's license beside it.
 *
 * A license is held against the family, while a download names one version, so
 * the IDs you pass to `download`, `downloadBytes`, `downloadUrl` and `checksums`
 * come from `versions` rather than from here.
 */
final class Database
{
    public function __construct(
        /** The family, e.g. `vpn_ip`. What the license is held against. */
        public readonly string $base,
        public readonly string $name,
        public readonly ?string $summary,
        /**
         * What your license permits: `evaluation`, `standard` or `redistribute`.
         * Null for an `unlicensed` family, which you hold no license for at all.
         */
        public readonly ?string $licenseType,
        public readonly ?DateTimeImmutable $starts,
        /** Null when the license does not expire. */
        public readonly ?DateTimeImmutable $expires,
        /** False when the license has lapsed; downloads are refused. */
        public readonly bool $inTerm,
        /** `licensed`, `expired` for a term that has ended, or `unlicensed`. */
        public readonly string $standing,
        /**
         * Every published version of this family, newest last.
         *
         * @var list<DatabaseVersion>
         */
        public readonly array $versions,
        /**
         * An Open database: free under CC BY-SA 4.0, so credit VPNDetection and
         * share what you build from it under the same license. Every
         * organization holds a `standard` license to it from the start.
         */
        public readonly bool $open = false,
        /**
         * When a rolling license next renews. Null when the license has no
         * defined term, when `expires` sets a hard stop instead, and when there
         * is none.
         */
        public readonly ?DateTimeImmutable $renewsAt = null,
        /**
         * The last day notice of non-renewal can be given for the term ending at
         * `renewsAt`. Null whenever that is, and when the agreement records no
         * notice period.
         */
        public readonly ?DateTimeImmutable $noticeDueAt = null,
    ) {
    }

    /** @internal */
    public static function fromWire(WireDatabase $w): self
    {
        return new self(
            base: $w->getBase(),
            name: $w->getName(),
            summary: $w->getSummary(),
            licenseType: $w->getLicenseType(),
            starts: Dates::immutable($w->getStarts()),
            expires: Dates::immutable($w->getExpires()),
            inTerm: $w->getInTerm(),
            standing: $w->getStanding(),
            versions: array_map(DatabaseVersion::fromWire(...), $w->getVersions()),
            open: $w->getOpen(),
            renewsAt: Dates::immutable($w->getRenewsAt()),
            noticeDueAt: Dates::immutable($w->getNoticeDueAt()),
        );
    }
}
