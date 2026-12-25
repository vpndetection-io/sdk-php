<?php

declare(strict_types=1);

namespace VPNDetection;

/**
 * The standalone bogon predicate.
 *
 * PHP forbids a static and an instance method of the same name in one class, so
 * the form that needs no client lives here while `Client::isBogon()` is what the
 * README teaches.
 */
final class Bogon
{
    /**
     * Whether an address is a bogon: private, loopback, link-local,
     * documentation, multicast or otherwise not routable on the public internet,
     * including the IPv6 equivalents and the 6to4 and Teredo ranges that wrap
     * them.
     *
     * These can never be VPN or proxy infrastructure, so the client answers them
     * itself and they never cost a request. An IPv6 address with a zone
     * (`fe80::1%eth0`) is judged without it.
     */
    public static function isBogon(string $ip): bool
    {
        $ip = self::unmapped(self::unzoned($ip));
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }
        $packed = inet_pton($ip);
        if ($packed === false) {
            return false;
        }
        foreach (strlen($packed) === 4 ? self::v4() : self::v6() as [$net, $mask]) {
            if (($packed & $mask) === $net) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether a string reads as an IPv4 or IPv6 address, an IPv6 one with a zone included.
     * The address is the path of a lookup, so other text would reach whatever call it names:
     * `myip` answers for the caller's own address.
     *
     * @internal What a lookup accepts; not part of the API.
     */
    public static function isAddress(string $ip): bool
    {
        return filter_var(self::unzoned($ip), FILTER_VALIDATE_IP) !== false;
    }

    /**
     * The IPv4 address an IPv4-mapped IPv6 address carries, dotted, and any other
     * string as given. A server listening on `::` sees an IPv4 visitor in the
     * mapped form, which read whole is inside `::ffff:0:0/96` and so would be
     * answered as a bogon with no request made.
     *
     * @internal What `isBogon` judges and a lookup sends; not part of the API.
     */
    public static function unmapped(string $ip): string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
            return $ip;
        }
        $packed = inet_pton($ip);
        if ($packed === false || substr($packed, 0, 12) !== "\0\0\0\0\0\0\0\0\0\0\xff\xff") {
            return $ip;
        }
        return (string) inet_ntop(substr($packed, 12));
    }

    /**
     * An IPv6 address without its zone, and any other string as given. The zone names an
     * interface of the machine that wrote it, so it is cut from the text, never resolved.
     */
    private static function unzoned(string $ip): string
    {
        $at = strpos($ip, '%');
        if ($at === false || $at === strlen($ip) - 1 || !str_contains(substr($ip, 0, $at), ':')) {
            return $ip;
        }
        return substr($ip, 0, $at);
    }

    /**
     * The answer a bogon gets, in the full shape the API serves at its widest
     * plan: `isBogon` true and every other flag present and false, every detail
     * object present and empty, `web` an empty list, an empty hostname, and a
     * location, AS, company and abuse contact of empty strings, zeros and false,
     * as the API answers a bogon.
     *
     * Note this is deliberately the WIDEST shape regardless of your plan, so do
     * not infer which fields your plan includes from a bogon answer.
     */
    public static function result(string $ip): Result
    {
        return new Result(
            ip: $ip,
            isVpn: false,
            isBogon: true,
            isHosting: false,
            isRelay: false,
            isTor: false,
            isCdn: false,
            isResproxy: false,
            isDcproxy: false,
            isMobproxy: false,
            isIspproxy: false,
            isPubproxy: false,
            vpn: new VpnDetail(),
            hosting: new ClassDetail(),
            relay: new ClassDetail(),
            tor: new ClassDetail(),
            cdn: new ClassDetail(),
            resproxy: new ProxyDetail(),
            dcproxy: new ProxyDetail(),
            mobproxy: new ProxyDetail(),
            ispproxy: new IspproxyDetail(),
            pubproxy: new PubproxyDetail(),
            raw: [],
            location: new Location(
                region: '',
                regionCode: '',
                city: '',
                postalCode: '',
                latitude: 0.0,
                longitude: 0.0,
                accuracyRadius: 0,
                geonameId: '',
                dmaCode: '',
                lastChanged: '',
            ),
            asn: new Asn(type: '', country: '', rpkiStatus: ''),
            isAnycast: false,
            isCarrier: false,
            isSatellite: false,
            isSsh: false,
            isSmtp: false,
            isWeb: false,
            isDnsResolver: false,
            isBittorrent: false,
            carrier: new CarrierDetail(),
            satellite: new SatelliteDetail(),
            ssh: new SshDetail(),
            smtp: new SmtpDetail(),
            web: [],
            dnsResolver: new DnsResolverDetail(),
            bittorrent: new BitTorrentDetail(),
            company: new Company(name: '', domain: '', type: '', country: ''),
            hostname: '',
            abuse: new AbuseContact(
                email: '',
                name: '',
                phone: '',
                address: '',
                country: '',
                network: '',
                validated: false,
                unvalidatedSince: '',
            ),
            isBot: false,
            bot: new BotDetail(),
            userAgent: new UserAgentVerdict(),
        );
    }

    /** @var list<array{0: string, 1: string}>|null */
    private static ?array $v4 = null;

    /** @var list<array{0: string, 1: string}>|null */
    private static ?array $v6 = null;

    // Parsed on first use rather than at class load: a consumer that never looks
    // up an address should not pay for the table, which matters more in PHP than
    // elsewhere because a web request pays it again on every hit.

    /** @return list<array{0: string, 1: string}> */
    private static function v4(): array
    {
        return self::$v4 ??= self::parse(Bogons::V4, 4);
    }

    /** @return list<array{0: string, 1: string}> */
    private static function v6(): array
    {
        return self::$v6 ??= self::parse(Bogons::V6, 16);
    }

    /**
     * CIDRs become packed network and mask byte strings, so containment is one
     * bytewise AND rather than any integer arithmetic 32 bits too wide for PHP.
     *
     * @param list<string> $cidrs
     * @return list<array{0: string, 1: string}>
     */
    private static function parse(array $cidrs, int $width): array
    {
        $out = [];
        foreach ($cidrs as $cidr) {
            [$net, $bits] = explode('/', $cidr, 2);
            $mask = self::mask((int) $bits, $width);
            $out[] = [inet_pton($net) & $mask, $mask];
        }
        return $out;
    }

    private static function mask(int $bits, int $width): string
    {
        $full = intdiv($bits, 8);
        $rem = $bits % 8;
        return str_repeat("\xff", $full)
            . ($rem === 0 ? '' : chr((0xff << (8 - $rem)) & 0xff))
            . str_repeat("\x00", $width - $full - ($rem === 0 ? 0 : 1));
    }
}
