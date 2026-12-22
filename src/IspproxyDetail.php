<?php

declare(strict_types=1);

namespace VPNDetection;

use DateTimeImmutable;
use VPNDetection\Internal\Model\IspproxyDetail as WireIspproxyDetail;

/**
 * ISP Proxy IP's row for the address: a proxy server in a datacenter, on address space an
 * internet service provider registers or announces.
 *
 * Every property is populated when the object is populated; the whole object is EMPTY
 * (`isEmpty()`) when `isIspproxy` is false. Its flag turns false 90 days after the last day it
 * was listed.
 */
final class IspproxyDetail
{
    public function __construct(
        /**
         * The proxy network's ID, or an empty string where unattributed, and the likely one below
         * `high` confidence.
         */
        public readonly ?string $provider = null,
        /**
         * The name the provider catalog gives the proxy network; an empty string where the
         * catalog names none or the address is unattributed.
         */
        public readonly ?string $providerName = null,
        /** The first day the address was listed as an ISP proxy, kept while it stays listed. */
        public readonly ?DateTimeImmutable $firstSeen = null,
        /**
         * The last day the address was listed as an ISP proxy, earlier than the newest day once
         * it is no longer listed.
         */
        public readonly ?DateTimeImmutable $lastSeen = null,
        /**
         * How sure we are that the address is an ISP proxy: `high` where we're sure, `medium`
         * where it likely is, and `low` where it may be, on evidence too weak to block it on
         * alone. A value the API adds later is handed back as served.
         */
        public readonly ?string $confidence = null,
    ) {
    }

    /** True when the API answered `{}`, which means the flag above it is false. */
    public function isEmpty(): bool
    {
        return $this->provider === null && $this->providerName === null && $this->firstSeen === null
            && $this->lastSeen === null && $this->confidence === null;
    }

    /** @internal */
    public static function fromWire(WireIspproxyDetail $w): self
    {
        return new self(
            provider: $w->getProvider(),
            providerName: $w->getProviderName(),
            firstSeen: Dates::immutable($w->getFirstSeen()),
            lastSeen: Dates::immutable($w->getLastSeen()),
            confidence: $w->getConfidence(),
        );
    }
}
