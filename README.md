# [<img src="https://s3.vpndetection.io/vpndetection-public/brand/mark.svg" alt="VPNDetection" height="28"/>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php) VPNDetection PHP Client Library

[![Packagist](https://img.shields.io/packagist/v/vpndetection/vpndetection.svg)](https://packagist.org/packages/vpndetection/vpndetection)
[![license](https://img.shields.io/packagist/l/vpndetection/vpndetection.svg)](LICENSE)

The official PHP client library for the [VPNDetection](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php) API.

It tells you whether an IP address is a VPN, residential proxy, Tor node, relay or hosting server.

## Getting Started

```bash
composer require vpndetection/vpndetection
```

Requires PHP 8.2 or newer. Everything is typed, and the tier-gated fields are nullable so an absent answer never reads as a false one.

## Usage

**Start with a free API key**, no card needed: create one in the [console](https://app.vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php) and pass it in. A free key returns the core fields on its organization's quota: `ip`, `is_vpn`, Tor and relay detection, `is_anycast`, `hostname` (the reverse DNS name), country-level `location` and `asn` with the AS's country and RPKI status. Past the quota, each lookup raises `quota_exceeded` until the quota resets ([below](#a-spent-quota)). A paid plan answers more fields, at the volume you need ([pricing](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php)).

```php
use VPNDetection\Client;
use VPNDetection\Options;

$client = new Client(new Options(apiKey: getenv('VPNDETECTION_API_KEY') ?: null));

$result = $client->lookup('45.83.91.1');
echo $result->isVpn ? 'yes' : 'no';   // yes
echo $result->location->country;      // the ISO 3166 country code
echo $result->asn->name;              // who runs the announcing network
```

### On a paid plan

A paid plan answers more fields, each plan its own set ([pricing](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php)): `is_hosting`, `is_cdn` and the five proxy flags as well, among them `is_ispproxy` (an ISP proxy: a proxy server in a datacenter, on address space an internet service provider registers or announces; the detail behind it is `ispproxy`), `is_bot` (whether an automated client such as a crawler uses the address), the carrier and satellite flags, the five service flags (SSH, SMTP, web, DNS resolver and BitTorrent), the AS's type, city-level `location`, the `company` and the `abuse` contact, the `bot` detail (whose bot, what it does and whether its operator vouches for the address), and the provider (its ID and its name), confidence and last-seen detail behind each flag. A lookup raises `quota_exceeded` once the organization has spent its quota, or a paid key has reached its overage cap ([a spent quota](#a-spent-quota)). A field your plan does not answer is absent from the answer.

```php
$result = $client->lookup('45.83.91.1');
$result->isVpn;               // true
$result->isHosting;           // true, on a plan that answers it
$result->vpn->provider;       // 'nordvpn', on a plan that answers it
```

### Your own address

```php
$result = $client->myIp();
echo $result->ip;   // the address we saw this call come from
```

Same answer `lookup` would give for that address, and the same cost against your quota. It is deliberately not cached: which address you are is the whole question, and a machine that moves between networks would otherwise be told where it used to be.

### Your plan and usage

```php
$acct = $client->myEntitlement();
echo $acct->plan->name;         // Free
echo $acct->plan->key;          // free
echo $acct->usage->requests;    // 580
echo $acct->usage->windowEnd->format(DATE_ATOM); // when the quota resets
```

Show `plan->name` and compare against `plan->key`: a plan's name can change, and its key never does. A value the API adds later to a plan's `tier`, a database's `standing` or `licenseType`, a format or a download's `outcome` comes back as the string it served, so check for the values you know rather than assuming the list is complete.

Usage counts against your organization's quota, from `windowStart` to `windowEnd`: the same number a lookup is gated on. `hardLimit` is where answers stop (on the free plan, the quota); `null` means never, the normal state of a paid plan with no overage cap, which is not the same as zero.

### Batch lookup

Look up many addresses at once. Bogons and cached answers are handled locally, and everything else goes to the batch endpoint in chunks of up to 1000 addresses, in parallel. The batch endpoint needs a paid plan:

```php
use VPNDetection\VPNDetectionException;

$results = $client->lookupBatch(['45.83.91.1', '8.8.8.8', '1.1.1.1']);

foreach ($results as $ip => $result) {
    if ($result instanceof VPNDetectionException) {
        echo "{$ip}: {$result->getMessage()}\n";
        continue;
    }
    echo "{$ip}: ", $result->isVpn ? 'vpn' : 'clean', "\n";
}
```

Results are keyed by address, in the order you first listed each one, so duplicates in your list collapse into a single entry and one address failing never loses the rest: it carries its error as its value, with the status the API would have given that address on its own. An address past the organization's quota carries its own `quota_exceeded` error as its value, and the rest of the batch is answered.

There's no limit on how many addresses you pass. How many chunks are in flight at once, how many times a failed chunk is retried, and how long each attempt may take are configurable per call:

```php
$results = $client->lookupBatch($manyIps, ['concurrency' => 4, 'retries' => 4, 'timeout' => 10]);
```

### Is that crawler really who it says?

Pass the `User-Agent` of the request you are deciding on, and on a plan that answers it, the answer says whose bot it names and whether this address bears that out: `verified`, `spoofed`, `unverifiable` or `not_bot`. A free key's answer never carries it, and `userAgent` is then null. A batch takes one agent per address, keyed as you pass the address:

```php
$result = $client->lookup('66.249.66.1', ['userAgent' => $_SERVER['HTTP_USER_AGENT'] ?? '']);

if ($result->userAgent?->verdict === 'spoofed') {
    // Claims to be a crawler its operator does not run from here.
}

$results = $client->lookupBatch(['66.249.66.1', '45.83.91.1'], [
    'userAgents' => ['66.249.66.1' => 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'],
]);
```

An empty agent is none. An answer with an agent is cached apart from the address's plain answer and from another agent's, and a private or reserved address is still answered locally, with an empty `userAgent`.

### Caching

Answers are cached by default, so repeat lookups of the same address are free:

```php
$client = new Client(new Options(apiKey: getenv('VPNDETECTION_API_KEY') ?: null));

$result = $client->lookup('45.83.91.1');
$result->isVpn;    // true, API request

$result2 = $client->lookup('45.83.91.1');
$result2->isVpn;   // true, no API request, result was cached
```

You can change the default cache variables (max size, TTL in seconds, etc) on initialization, or even disable it:

```php
$key = getenv('VPNDETECTION_API_KEY') ?: null;

$client = new Client(new Options(apiKey: $key, cacheMaxSize: 50_000, cacheTtlSeconds: 6 * 60 * 60));
$clientNoCache = new Client(new Options(apiKey: $key, cache: false));
```

An answer whose `capReached` is true (none is today, and it raises `CapReachedException`) is cached for a minute at most, in memory and in a `cacheStore`, and each hit raises again.

The cache lives on the client instance, so how much it buys you depends on how long that instance lives. A worker, a queue consumer or a long-running server gets the full benefit. Under PHP-FPM or mod_php the client is built for every request, so give it a PSR-16 cache that outlives the request, such as your framework's:

```php
$client = new Client(new Options(apiKey: getenv('VPNDETECTION_API_KEY') ?: null, cacheStore: $cache));
```

Entries are keyed by a hash of your API key, the base URL and the address, so two keys never share an answer, and they live `cacheTtlSeconds`. The store's own eviction takes the place of `cacheMaxSize`, and a store that fails is a miss, never a failed lookup. `vpndetection/symfony` and `vpndetection/laravel` wire the framework's cache for you. Through it their error log for a spent quota holds to once a minute, and each of their warnings to once an hour, across requests; with no `cacheStore` each holds per request, which under PHP-FPM is every request.

### Private and reserved addresses

Private, loopback, link-local, documentation and multicast addresses (and their IPv6 equivalents, including the 6to4 and Teredo ranges) can never be VPN or proxy infrastructure. The library answers them locally, so they cost no request and no quota:

```php
$result = $client->lookup('192.168.1.1');
$result->isBogon;   // true, answered locally with no request
$result->isVpn;     // false
```

The check is available on the client, which is handy when your inputs are addresses anyway:

```php
$client->isBogon('10.0.0.1');   // true
$client->isBogon('8.8.8.8');    // false
```

It is also callable on its own, if you want it without a client:

```php
use VPNDetection\Bogon;

Bogon::isBogon('10.0.0.1');   // true
```

### Errors

Failures throw a `VPNDetectionException` carrying a `kind` and a `isRetryable()` flag:

```php
use VPNDetection\VPNDetectionException;

try {
    $client->lookup('1.1.1.1');
} catch (VPNDetectionException $err) {
    echo $err->kind->value, ' ', $err->isRetryable() ? 'retryable' : 'final', "\n";
}
```

`kind` is one of `bad_request`, `unauthorized`, `forbidden`, `rate_limited`, `quota_exceeded`, `server_error` or `network`.

Note that `rate_limited` and `quota_exceeded` both arrive as HTTP 429 and are not the same thing. A rate limit is when the API faces extreme traffic bursts and so retrying later works; but a 429 without `Retry-After` is `quota_exceeded`: the organization's quota is spent (or a paid key's overage cap is reached), and it lasts until the quota resets. The library retries rate limits for you, but never a spent quota.

### A spent quota

The API answers a spent quota with a `429`, raised as `quota_exceeded`. An answer whose `capReached` is true (none is today) raises `CapReachedException`, so an integration never carries on without the fields it was built on: `lookup`, `myIp`, each address of `lookupBatch`, fresh or from the cache. Its kind is `quota_exceeded`, `isRetryable()` is false and the status is 200. It is never retried, and carries the answer as `$err->result`, a `Result`. `VPNDetectionException` types `result` as nullable, since no other failure carries one, and on a `CapReachedException` it is never null. No option turns it off. Catch `VPNDetectionException` and test `$err->kind === ErrorKind::QuotaExceeded` to take it and a 429's spent quota alike, which carries no `result`:

```php
use VPNDetection\CapReachedException;
use VPNDetection\ErrorKind;
use VPNDetection\VPNDetectionException;

try {
    $result = $client->lookup('45.83.91.1');
} catch (CapReachedException $err) {
    $result = $err->result;   // the answer that carried capReached
} catch (VPNDetectionException $err) {
    if ($err->kind === ErrorKind::QuotaExceeded) {
        // The quota is spent until it resets, and the library does not retry it.
    }
}
```

In a batch the entry's value is that error, as a failing address's is, and the batch returns:

```php
foreach ($client->lookupBatch($ips) as $ip => $answer) {
    if ($answer instanceof CapReachedException) {
        $carried = $answer->result;   // the answer for this address
    }
}
```

A bogon never raises.

### Timeouts and retries

Each attempt gives up after 30 seconds, and a transient failure is retried twice. Both can be changed for the client, and for a single call:

```php
$client = new Client(new Options(apiKey: getenv('VPNDETECTION_API_KEY') ?: null, timeout: 10, retries: 4));

$result = $client->lookup('45.83.91.1', ['timeout' => 2.5, 'retries' => 0]);
```

The timeout is in seconds and applies to each attempt, so a retried call can take longer in total. An attempt that runs out of time fails as a retryable `network` error. A database download isn't bound by it, since a large file takes as long as it takes.

### Database downloads

If your key carries the `db.download` scope, the licensed databases are available through `$client->database`. `download` fetches one to a path, streaming it straight to disk so that nothing bigger than a chunk is ever held in memory:

```php
$databases = $client->database->list();

$written = $client->database->download('vpn_ip_extended_v1', 'mmdb', '/srv/data/vpn_ip_extended_v1.mmdb');
echo "{$written} bytes";
```

Or take the time-limited link and run the transfer yourself, or take a small database as bytes:

```php
$url = $client->database->downloadUrl('vpn_ip_extended_v1', 'mmdb');
$bytes = $client->database->downloadBytes('cdn_ip_v1', 'csvgz');
```

`downloadBytes` holds the whole file in memory, and the catalog runs from `cdn_ip_v1` at 10 KB to `resproxy_ip_90d_v1` at 1.79 GB, so use `download` for anything you have not measured: past your `memory_limit` this is a fatal error, not merely a slow one.

Each of the three takes `build`, the build a `database.updated` webhook names, so the file is the one whose `sha256` the webhook carries rather than whatever is live by the time you ask. Without it you get the live build. A build is kept 7 days, and one pruned since is a `bad_request` with status 410; a value that is no build's name throws `InvalidArgumentException` before any request:

```php
$data = $event['data']; // a database.updated webhook's
$client->database->download($data['dataset'], 'mmdb', "/srv/data/{$data['dataset']}.mmdb", build: $data['build']);
```

### Sign in with OAuth (device flow)

A program running on the person's own machine can let them sign in with a browser and pick one of their API keys, instead of asking them to paste it:

```php
$client = new Client(new Options(apiKey: getenv('VPNDETECTION_API_KEY') ?: null));

$device = $client->oauth->deviceAuthorization('your-client-id', [
    'scope' => 'account.read apikeys.read apikeys.reveal',
]);
echo "Open {$device->verificationUri} and enter {$device->userCode}\n";

$token = $client->oauth->pollDeviceToken('your-client-id', $device);
if ($token->apikey === null) {
    throw new RuntimeException("no API key came back: none was picked, or it can't be shown again");
}
$keyed = new Client(new Options(apiKey: $token->apikey));
```

A denied sign-in throws `OauthAccessDeniedException` and a code that ran out `OauthExpiredTokenException`. `$client->oauth->revoke('your-client-id', $token->refreshToken)` signs the machine out again. Only a client we registered, such as our CLI, can use the device flow: an app of your own signs people in with the authorization code flow below.

### Sign in with OAuth (authorization code)

An app that can take a browser redirect signs the person in there instead, with a PKCE pair made for that one sign-in:

```php
$client = new Client(new Options(apiKey: getenv('VPNDETECTION_API_KEY') ?: null));
$redirectUri = 'http://127.0.0.1:8765/callback';
$pkce = $client->oauth->createPkce();

$url = $client->oauth->authorizationUrl('your-client-id', $redirectUri, $pkce->challenge, [
    'scope' => 'apikeys.use', 'state' => 'your-state',
]);
// Open $url in the browser. Its redirect to $redirectUri carries code and state.
$token = $client->oauth->exchangeAuthorizationCode('your-client-id', $code, $pkce->verifier, $redirectUri);
```

Check that `state` came back as you sent it before you exchange `code`, which works once. The client ID can also be the https URL of a client metadata document your app serves, and such an app is never handed a key, so `$token->apikey` stays `null`.

### Register a client

An app with no client ID, and no client metadata document to use as one, registers itself, then signs in with the `clientId` it gets back as the client ID for `authorizationUrl` and `exchangeAuthorizationCode`:

```php
$client = new Client(new Options(apiKey: getenv('VPNDETECTION_API_KEY') ?: null));
$registration = $client->oauth->register(['http://127.0.0.1:8765/callback'], ['clientName' => 'Your App']);
```

Each redirect URI must be https on a public host name, or http on a loopback address, which then matches any port. Nothing is kept until a person approves the client, so an app with no client ID saved can simply register again.

### Absent is not false

The free plan leaves out `isHosting`, `isCdn`, the five proxy flags (`isIspproxy` and `ispproxy` among them), `isBot`, the carrier, satellite and service flags, `company`, `abuse`, `bot` and the AS's type, and of the detail behind each flag it answers only Tor's and relay's. Every answer to a key carries `capReached`, `false` today ([above](#a-spent-quota)). A field your key does not include is `null`, which is not the same answer as `false`: `null` means "not in your plan", `false` means "checked, and no". That includes `isVpn` and `asn->type` wherever an answer leaves them out: they read `null`, never `false` or `''`.

```php
$result->isHosting ?? false;   // when you only want the flag
$result->isHosting === null;   // on the free plan: not in your plan
$result->asn->type === null;   // on the free plan: not in your plan
$result->isVpn === null;       // when an answer leaves it out: not in this answer, never "not a VPN"
```

## Other Libraries

There are official VPNDetection client libraries available for many languages including PHP, Python, Go, Java, Ruby, and many popular frameworks such as Django, Rails, and Laravel. See our GitHub at https://github.com/vpndetection-io for more.

## About VPNDetection

VPN Detection API: Accurate anonymity detection identifying VPNs, residential proxies, hosting servers, Tor nodes, CDNs, relays and more.

[<picture><source media="(prefers-color-scheme: dark)" srcset="https://s3.vpndetection.io/vpndetection-public/brand/logo-dark.svg"><img src="https://s3.vpndetection.io/vpndetection-public/brand/logo.svg" alt="VPNDetection" height="40"/></picture>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php)

## License

This project is licensed under the [MIT License](LICENSE).
