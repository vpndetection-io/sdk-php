# [<img src="https://s3.vpndetection.io/vpndetection-public/brand/mark.svg" alt="VPNDetection" height="28"/>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php) VPNDetection PHP Client Library

[![Packagist](https://img.shields.io/packagist/v/vpndetection/vpndetection.svg)](https://packagist.org/packages/vpndetection/vpndetection)
[![license](https://img.shields.io/packagist/l/vpndetection/vpndetection.svg)](LICENSE)

Know in PHP whether the person behind a form or an order hides behind a VPN, a proxy, Tor or a relay, with typed answers that may be null. This is [VPNDetection](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php)'s own client, built on Guzzle.

## Getting Started

```bash
composer require vpndetection/vpndetection
```

PHP 8.3 is the oldest it runs on. If Composer settles for a 4.x release, your lock file holds an older Guzzle: `composer require vpndetection/vpndetection -W` moves both.

Make a key in the [console](https://app.vpndetection.io/auth/signup?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php), which is free and asks for no card, and set it as `VPNDETECTION_API_KEY`. Then find out who is writing to you through your contact form:

```php
<?php // contact.php

require __DIR__ . '/vendor/autoload.php';

use VPNDetection\Client;
use VPNDetection\Options;
use VPNDetection\Result;
use VPNDetection\VPNDetectionException;

function decide(?Result $sender): string
{
    return match (true) {
        $sender === null => 'record',
        $sender->isRelay => 'allow',
        $sender->isTor, $sender->isVpn => 'ask',
        default => 'allow',
    };
}

$client = new Client(new Options(
    apiKey: getenv('VPNDETECTION_API_KEY') ?: null,
    timeout: 2,
    retries: 0,
));

// The web server fills in REMOTE_ADDR. In a terminal, name an address yourself.
$address = $_SERVER['REMOTE_ADDR'] ?? $argv[1];
try {
    $sender = $client->lookup($address);
} catch (VPNDetectionException $e) {
    error_log("sender not checked: {$e->kind->value}");
    $sender = null;
}
echo decide($sender), PHP_EOL;
```

`php contact.php 193.138.218.74` prints `ask`. That one is a VPN server in Malmö, so its sender solves a CAPTCHA and the message is delivered like any other. `record` delivers it as well, with "address not checked" in the subject, because a contact form has to work on days when a lookup doesn't. Somebody on iCloud Private Relay leaves the `match` before the VPN flag is read. Apple hides an iPhone's address from every site opened in Safari, so it says nothing about this sender.

All of this works with a free key, which also tells you the country and the network. For the name of the VPN, or the flags about proxies and servers, you need [a paid plan that answers them](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php).

A residential or mobile proxy answer can be about a neighbor. `$result->resproxy->match` (`mobproxy` has it too) reads `address` when the visitor's own address was in the proxy network, and `block` when, on IPv6, another address of the same home's or phone's /64 was in it in the last 7 days.

## What changes under PHP-FPM

**Your key.** PHP-FPM starts its workers with an empty environment, so `getenv()` finds nothing of what you exported on the server, and no error says so. The sign is in the console, under **API** > **Keys**, where the key's **Last used** stands still while people write to you. Put the key in the pool's configuration, often a file called `www.conf`, and reload. (In the official Docker images the environment gets through by itself.)

```ini
env[VPNDETECTION_API_KEY] = "YOUR_API_KEY"
```

**The cache.** The client keeps each answer for an hour, but under PHP-FPM or mod_php it lives no longer than the request it was made in. We counted six lookups for six page views by one visitor. With a store that outlives the request, it was one:

```bash
composer require symfony/cache
```

```php
use Symfony\Component\Cache\Adapter\ApcuAdapter;
use Symfony\Component\Cache\Psr16Cache;

$client = new Client(new Options(
    apiKey: getenv('VPNDETECTION_API_KEY') ?: null,
    timeout: 2,
    retries: 0,
    cacheStore: new Psr16Cache(new ApcuAdapter('visitors')),
));
```

| Your server has | Give `Psr16Cache` a | The answers are shared by |
| --- | --- | --- |
| APCu | `new ApcuAdapter('visitors')` | the workers of this server |
| Redis, with phpredis or Predis | `new RedisAdapter(RedisAdapter::createConnection('redis://localhost', ['lazy' => true]))` | all your servers |
| neither, like most shared hosting | `new FilesystemAdapter('visitors')` | the workers of this server, through its disk |

Any other PSR-16 cache will do too. Its entries are named by a hash of the address and your key, and a store that breaks down costs you lookups and never an error. For Redis that takes the `lazy` option, since without it a server that is down throws before the client exists. A queue worker keeps its memory, so one client made at the start is enough there. [Laravel](https://docs.vpndetection.io/sdks/laravel?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php) and [Symfony](https://docs.vpndetection.io/sdks/symfony?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php) have packages that use the app's own cache.

**Time.** A worker can't serve anyone else while it waits for us, and on Linux `max_execution_time` won't cut it short, since waiting isn't counted. Left alone, the client makes three attempts of 30 seconds, which suits a script at night. For a page, keep the two seconds and the single attempt from above.

**The address** is what PHP-FPM gets right by itself, as nginx and Apache hand over whoever connected to them. If that is your CDN or load balancer, all your visitors look like it, and nobody is ever on a VPN. [A few lines of nginx](https://docs.vpndetection.io/get-started/visitor-address?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php) put the visitor back into `REMOTE_ADDR`, and the PHP stays as it is.

## When no answer comes

There is one exception to catch, and its `kind` is an enum:

| `ErrorKind::` | What happened | What helps |
| --- | --- | --- |
| `QuotaExceeded` | your organization's quota is used, or a paid plan is at its overage cap | the reset, or somebody with access to Billing |
| `RateLimited` | too many lookups in a short time | waiting `$e->retryAfterSeconds` |
| `Network`, `ServerError` | we couldn't be reached, took too long or broke | trying the address again later |
| `Unauthorized`, `Forbidden` | the key is wrong or revoked, or may not do this, or not from this server | a look at the key, soon: nobody is being checked |
| `BadRequest` | the text is no IP address, or a free key sent a batch | fixing the call |

`$e->isRetryable()` says whether another attempt could work. A used-up quota is the kind that lasts, so [catch it by name](https://docs.vpndetection.io/get-started/sdks?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php#when-your-quota-is-used) and tell a person. (`CapReachedException`, for an answer marked `cap_reached`, has the same kind and extends the same class.)

## Go back over the ones you recorded

The messages you marked can be looked up at night, and on a paid plan a whole list goes out in one call:

```php
$recorded = ['193.138.218.74', '172.225.42.64', '128.100.5.23', 'n/a'];

foreach ($client->lookupBatch($recorded, ['timeout' => 30, 'retries' => 2]) as $address => $sender) {
    $failed = $sender instanceof VPNDetectionException;
    echo $address, ': ', $failed ? $sender->kind->value : decide($sender), PHP_EOL;
}
```

```text
193.138.218.74: ask
172.225.42.64: allow
128.100.5.23: allow
n/a: bad_request
```

**An address that fails has its exception as its value**, so read no flag before the `instanceof`. The rest of the list is answered all the same, and an address listed twice is one entry. You can pass any iterable of strings, such as `array_column($rows, 'address')`, though a `null` among them stops the call before anything is sent. A request holds up to a thousand addresses and 3 MB, so very long lines are spread over more of them, and eight requests go out together. A free key is refused a batch of two or more, with `BadRequest` and status 402 for each address, so loop over `lookup` there.

## Is it really Googlebot?

A crawler's name in `User-Agent` proves nothing until you ask who stands behind the address. On a page that crawlers do ask for, send the header along with the lookup:

```php
$sender = $client->lookup($address, ['userAgent' => $_SERVER['HTTP_USER_AGENT'] ?? '']);
```

Then put the verdict between the relay and the rest:

```php
echo match (true) {
    $sender?->isRelay => 'allow',
    $sender?->userAgent?->verdict === 'verified' => 'allow',
    $sender?->userAgent?->verdict === 'spoofed' => 'refuse',
    default => decide($sender),
}, PHP_EOL;
```

`default` gets the browsers, the bots nobody can vouch for, and everyone if your plan has no verdict. An address is looked up again for each new `User-Agent` it sends, so leave the header off a contact form. In a batch, the headers go in `'userAgents'`, keyed by address. [Real crawlers and forged ones](https://docs.vpndetection.io/guides/verify-crawlers?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php) has the whole rule.

## Everything in `Options`

| Argument | Default | What it does |
| --- | --- | --- |
| `apiKey` | | your key |
| `timeout` | `30.0` | seconds for each attempt; `0` sets no limit |
| `retries` | `2` | further attempts after a failure that may pass |
| `cache` | `true` | `false` remembers nothing |
| `cacheTtlSeconds` | `3600.0` | how long an answer is kept; a failure never is |
| `cacheMaxSize` | `10_000` | addresses in the client's own memory |
| `cacheStore` | | a PSR-16 cache in place of that memory |
| `concurrency` | `8` | requests of a batch under way at once |
| `httpClient` | a new Guzzle client | your own, for an outgoing proxy or a mock in tests |
| `baseUrl` | our API | a stand-in to [rehearse failures](https://docs.vpndetection.io/get-started/production?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php) with |

`timeout` and `retries` go on a single call too, as in `lookup($address, ['timeout' => 5])`, and a misspelled name there throws. Private addresses such as `192.168.1.20` never leave your server: the client answers them with `isBogon` true and the other flags false, and they use no quota. `VPNDetection\Bogon::isBogon($address)` is that test alone.

In Laravel and Symfony, keep `Options` and the objects you get at sign-in out of `dump()` and `dd()`. They can print your API key, the person's tokens and the codes used to sign in.

## How much of the quota is left

```php
$mine = $client->myEntitlement();
$usage = $mine->usage;
printf("%s: %d of %d lookups, reset on %s\n", $mine->plan->name, $usage->requests, $usage->quota, $usage->windowEnd->format('j M, H:i T'));
```

The count is a few seconds behind. Answers stop at `$usage->hardLimit`, which is the quota itself on the free plan, and `null` if nothing stops them. Show people `plan->name`, and compare `plan->key` in code, since a name can change. `$client->myIp()` looks up the address your server calls from. It counts like any lookup and is never cached.

## Keep a file instead

A server that may not call out, or a log of ten million lines, is better off with a database on disk. Every organization has Tor IP, so this runs with any key that has **Download databases** ticked:

```php
$file = __DIR__ . '/tor_ip_v1.mmdb';
$newest = $client->database->checksums('tor_ip_v1', 'mmdb')->sha256;

if (!is_file($file) || hash_file('sha256', $file) !== $newest) {
    $client->database->download('tor_ip_v1', 'mmdb', $file);
}
```

Run it from cron once a day. The new file is written beside the old one and takes its name when it is complete, so a page that opens it at that moment gets one or the other, whole. It arrives in small pieces, and `timeout` doesn't bound the transfer as a whole. `downloadBytes` returns the contents as a string, and for a large database that ends in PHP's fatal error about `memory_limit`.

`list()` names the databases and your license for each, `metadata()` their columns, `downloads()` who fetched what, and `downloadUrl()` gives you a link that expires. The three that fetch take `build:`, for the build a webhook told you about. It is kept 7 days, and after that you get `BadRequest` with status 410. [The database API](https://docs.vpndetection.io/integrations/database-api?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php) covers the rest, and for a database you have no license for, [ask us for an evaluation](https://vpndetection.io/contact?purpose=evaluation&subject=Evaluation+license&utm_source=readme&utm_medium=referral&utm_campaign=sdk-php).

## For apps that sign people in

These calls are for an app whose users have VPNDetection accounts themselves. An app of your own never gets to see their key. It gets a token for our [MCP server](https://docs.vpndetection.io/integrations/mcp?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php), which looks addresses up on their quota, while `lookup` takes a key and no token. [Keys and sign-in](https://docs.vpndetection.io/api/auth?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php#oauth-tokens) lists the scopes. Set `$oauth = $client->oauth` on the client you made above. These calls leave its API key out of the request.

### Sign in with OAuth (device flow)

For a program in a terminal. The person opens a page on any device and types a short code:

```php
$device = $oauth->deviceAuthorization('your-client-id', ['scope' => 'account.read apikeys.read apikeys.reveal']);
echo "Open {$device->verificationUri} and enter {$device->userCode}", PHP_EOL;

$token = $oauth->pollDeviceToken('your-client-id', $device);
if ($token->apikey === null) {
    exit("No key was picked, or the one picked can't be shown again." . PHP_EOL);
}
$client = new Client(new Options(apiKey: $token->apikey));
```

`pollDeviceToken` waits for the person. It throws `OauthAccessDeniedException` when they say no and `OauthExpiredTokenException` when the code runs out, and `$oauth->revoke('your-client-id', $token->refreshToken)` signs out again. This flow is open to clients we registered, such as our command line tool, and to no others.

### Sign in with OAuth (authorization code)

For a web app of yours, spread over two requests. The first sends the person to us, and the session keeps what the second will need:

```php
session_start();
$pkce = $oauth->createPkce();
$_SESSION['verifier'] = $pkce->verifier;
$_SESSION['state'] = bin2hex(random_bytes(16));

header('Location: ' . $oauth->authorizationUrl('your-client-id', 'https://your-app.example/callback', $pkce->challenge, [
    'scope' => 'apikeys.use',
    'state' => $_SESSION['state'],
]));
```

The second is your callback:

```php
session_start();
if (!isset($_SESSION['state'], $_GET['code']) || !hash_equals($_SESSION['state'], $_GET['state'] ?? '')) {
    http_response_code(400);
    exit;
}
$token = $oauth->exchangeAuthorizationCode('your-client-id', $_GET['code'], $_SESSION['verifier'], 'https://your-app.example/callback');
```

Someone who said no comes back with an `error` in place of the code. A code works once. Keep `accessToken` and `refreshToken`: `apikey` is `null` here, and `exchangeRefreshToken('your-client-id', $token->refreshToken)` trades the second for a new pair, also once. Instead of a client ID you can use the https address of a client metadata document that your app serves.

### Register a client

An app that has no client ID and serves no such document asks for an ID in code, and uses `$registration->clientId` from then on:

```php
$registration = $oauth->register(['https://your-app.example/callback'], ['clientName' => 'Your App']);
```

The address must be https on a public host name. For a program on the person's own machine it can be `http://127.0.0.1`, with any port. We store nothing until the first person approves the app, so registering again does no harm.

## Keep the answer with the message

`$sender->raw` is the answer as an array, under the API's own names, and `json_encode($sender->raw)` fits a JSON column (an empty object in it is written as `[]`). When somebody asks in spring why a message needed a CAPTCHA, the address may belong to someone else by then. The array of a private address is empty, since nothing was asked.

## null behaves like false

An `if` can't tell them apart, so a rule about a field outside your plan never runs and never complains. `null` means that [nobody checked](https://docs.vpndetection.io/get-started/plans-and-fields?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php#a-missing-field-is-not-false):

```php
if ($sender->isHosting) { /* with a free key, not even for a server */ }
if ($sender->isHosting === null) { /* with a free key, always */ }
```

## Other Libraries

There are official VPNDetection client libraries available for many languages including PHP, Python, Go, Java, Ruby, and many popular frameworks such as Django, Rails, and Laravel. See our GitHub at https://github.com/vpndetection-io for more.

## About VPNDetection

VPN Detection API: Accurate anonymity detection identifying VPNs, residential proxies, hosting servers, Tor nodes, CDNs, relays and more.

[<picture><source media="(prefers-color-scheme: dark)" srcset="https://s3.vpndetection.io/vpndetection-public/brand/logo-dark.svg"><img src="https://s3.vpndetection.io/vpndetection-public/brand/logo.svg" alt="VPNDetection" height="40"/></picture>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-php)

## License

This project is licensed under the [MIT License](LICENSE).
