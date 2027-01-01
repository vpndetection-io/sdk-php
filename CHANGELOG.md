# Changelog

What each release changed for you, newest first. Each line is a commit's summary, linked to its full description and diff. Releases before 4.3.2 are described by their release commits.

## 5.6.0 - 2027-01-01

### Features

- Require PHP 8.3 or later ([`7fac212`](https://github.com/vpndetection-io/sdk-php/commit/7fac212cb97e7fd99cff4b3f0ef70e2d67b327bf))

### Fixes

- Keep block rules and their alternatives working after array_filter() ([`aaea4eb`](https://github.com/vpndetection-io/sdk-php/commit/aaea4eb138553d5dee51f77ebffaa36ba1b61e1b))
- Recognize three more crawlers when you enable allowBots ([`d94678d`](https://github.com/vpndetection-io/sdk-php/commit/d94678d2336cf00c391c26c5ad5cc8519ebe53d1))

## 5.5.2 - 2026-12-31

### Fixes

- Refuse a base URL whose backslash or tab would send the key to another host ([`3a149cd`](https://github.com/vpndetection-io/sdk-php/commit/3a149cd0202a62bc386d4d6d98fc11b11e32f831))
- var_dump and print_r of a sign-in show no token, API key, verifier or device code ([`6206211`](https://github.com/vpndetection-io/sdk-php/commit/62062112a48fe4800ae2728682a86e187b81fe5e))
- Keep a refused certificate's error number and a reset connection's class ([`0c5ad2a`](https://github.com/vpndetection-io/sdk-php/commit/0c5ad2a4cf834900ffee07ffd8d06bb5ebe67cbd))
- Middleware: ignore an any-of entry that names nothing ([`4189da7`](https://github.com/vpndetection-io/sdk-php/commit/4189da76c97004ec8560e1b5e39a24a6bd122b53))
- Middleware: refuse a list entry that is no condition when built ([`20ce5c9`](https://github.com/vpndetection-io/sdk-php/commit/20ce5c9aadf4323158cc7862af1e2dc361def310))
- Middleware: take a null timeout or retry count as the default ([`9ee339c`](https://github.com/vpndetection-io/sdk-php/commit/9ee339ce90ad214ffd67c04a4ff8a9fcb21029b4))
- Fail one address alone on a batch error the client cannot read ([`4ac1d1e`](https://github.com/vpndetection-io/sdk-php/commit/4ac1d1e1db70aff75d1eec4e8392459c8d9271e9))
- Read a Retry-After too large for an integer as a spent quota ([`4178f64`](https://github.com/vpndetection-io/sdk-php/commit/4178f644b5342756a479f290327762e07a1e8c09))
- Middleware: recognize five more crawlers ([`da448f8`](https://github.com/vpndetection-io/sdk-php/commit/da448f8ce680dcb562a885e25efa246e8f58f1d1))

## 5.5.1 - 2026-12-29

### Fixes

- Middleware: read a client address written with its port ([`33fb150`](https://github.com/vpndetection-io/sdk-php/commit/33fb150552396c1b2e7b5f605f6a9dfe5aebf1da))
- Send a batch's user agents as an object when a line is a whole number ([`d0ae723`](https://github.com/vpndetection-io/sdk-php/commit/d0ae723fab92ffcb3826c9281f7636bb90fe6241))
- Options written as JSON show neither the API key nor a base URL's login ([`d6a6e50`](https://github.com/vpndetection-io/sdk-php/commit/d6a6e50fe62b86272571d3840e5635e9f592ae9f))
- Middleware: recognize three more crawlers ([`68065e3`](https://github.com/vpndetection-io/sdk-php/commit/68065e3ea13333f64a28fa0c13588e7b855dfc29))

## 5.5.0 - 2026-12-28

### Features

- Read a proxy's match: this address, or one in its home's IPv6 /64 ([`a3f349e`](https://github.com/vpndetection-io/sdk-php/commit/a3f349e0b6459b045face85ca948e2c3dda8ef2f))

### Fixes

- Keep very long batch lines from failing the addresses sent with them ([`98f9bea`](https://github.com/vpndetection-io/sdk-php/commit/98f9beaf2b1f04987317e8e1d52e35e53ea3c9cb))
- Refuse a download redirect that is no whole http or https URL ([`293c16f`](https://github.com/vpndetection-io/sdk-php/commit/293c16febfdba9c389fc2df2e4ecf49d77278005))
- Refuse a base URL whose host every request would fail on ([`753ab0e`](https://github.com/vpndetection-io/sdk-php/commit/753ab0e547b44725493f5f5f9fc9e4a8de84ccb2))
- Refuse a base URL with an @ after its host ([`2f63fda`](https://github.com/vpndetection-io/sdk-php/commit/2f63fda7ee6e023d1b55b4f756e785bebb329beb))
- Middleware: recognize five more crawlers ([`f0ea2e5`](https://github.com/vpndetection-io/sdk-php/commit/f0ea2e52e14aaead3d9226a01910796be7d60017))

## 5.4.3 - 2026-12-27

### Fixes

- Refuse a base URL no request can be sent to when the client is built ([`577b354`](https://github.com/vpndetection-io/sdk-php/commit/577b35412280fa65e071804262de4f73735dfc44))
- Wait out a Retry-After date by its numbers, whatever weekday it names ([`0f8b3a3`](https://github.com/vpndetection-io/sdk-php/commit/0f8b3a3bcbcd651dff70b50a7ad1a174f728ddfa))
- Refuse an unknown database format as a bad request ([`16c3fa1`](https://github.com/vpndetection-io/sdk-php/commit/16c3fa118519257f7943c133a4b07d036fb35c93))

## 5.4.2 - 2026-12-27

### Fixes

- Keep the API key and a base URL's login out of dumps and errors ([`29b9017`](https://github.com/vpndetection-io/sdk-php/commit/29b901742f181a8d8b2bb0d223ccda8ed48dc220))
- Keep a signed download link's query out of a failed download's error ([`ddc9ea4`](https://github.com/vpndetection-io/sdk-php/commit/ddc9ea43074ef9c1c6c7a9c55022c06adea6d563))
- Keep a batch whole when an address or User-Agent is not UTF-8 ([`d8b5789`](https://github.com/vpndetection-io/sdk-php/commit/d8b578910be99d70e7d79cfdc1a3fe6c44023ebf))
- Refuse an answer with a null the API never sends ([`d33cacf`](https://github.com/vpndetection-io/sdk-php/commit/d33cacf626b4e5e1fa049f6b717f9bc5904effef))
- Middleware: log an error when the base URL answers 404 ([`0c452e1`](https://github.com/vpndetection-io/sdk-php/commit/0c452e1b2bb47b219d776b13313d59d885e1fe5b))
- Keep a connection failure's class and error number, and refuse a sign-in link on a base URL that is no URL ([`b225876`](https://github.com/vpndetection-io/sdk-php/commit/b22587667c4b77be2543df9894375f814c3efd59))
- OAuth: a revocation answered by a redirect is an error, not a sign-out ([`0831a30`](https://github.com/vpndetection-io/sdk-php/commit/0831a3071e8c7ebf6cfb17ca0aaef374a0e803cf))
- OAuth: refuse an empty object where an answer's list belongs ([`0f81151`](https://github.com/vpndetection-io/sdk-php/commit/0f811514f0df53b33cdf8f217709f4b4cbc233c2))
- Middleware: recognize 4 more crawlers ([`2dbc52f`](https://github.com/vpndetection-io/sdk-php/commit/2dbc52faff8475c8fac428d31adc19902e58b7b9))

## 5.4.1 - 2026-12-26

### Fixes

- Refuse an answer that leaves out a required member that may be null ([`c00b6c6`](https://github.com/vpndetection-io/sdk-php/commit/c00b6c6065a240e1676cafee0a44c7e80966213e))
- Middleware: recognize 8 more crawlers ([`2c371b1`](https://github.com/vpndetection-io/sdk-php/commit/2c371b1b632df26e96c693756ab137d5654c6b9d))

## 5.4.0 - 2026-12-25

### Features

- Middleware: say when a crawler's agent was kept off the lookup ([`3e8656c`](https://github.com/vpndetection-io/sdk-php/commit/3e8656c4c939310d179f8f0d26c853cde64eb790))

### Fixes

- Refuse a lookup of text that is no IP address, with nothing sent ([`c3a48f5`](https://github.com/vpndetection-io/sdk-php/commit/c3a48f54920d89fcc1a5204a5240f3c8b4c05087))
- Refuse a lookup answer whose vpn, web or other member is null ([`88360db`](https://github.com/vpndetection-io/sdk-php/commit/88360dbe0f3d5d9393800f900fa0f7da6b0563c3))
- Count a signal handler's own time in a device sign-in's wait ([`dace59b`](https://github.com/vpndetection-io/sdk-php/commit/dace59b865ac6b55ad0842732ff194353014d738))
- Keep a signed download link's query out of a failed download's error ([`a154fad`](https://github.com/vpndetection-io/sdk-php/commit/a154fadaaaf72b1fb3209b571f2a8f5ea46a0277))
- Middleware: recognize seven more crawlers ([`e34b96c`](https://github.com/vpndetection-io/sdk-php/commit/e34b96caaaafc6912c52dd4c592c8e849b6f91c3))

## 5.3.0 - 2026-12-24

### Features

- Database: add the members the API serves that the SDK dropped ([`75564b9`](https://github.com/vpndetection-io/sdk-php/commit/75564b917cd815614bda17afe00dd506a042f500))
- Middleware: log a refused key, a failed lookup and a missing key ([`140b5e8`](https://github.com/vpndetection-io/sdk-php/commit/140b5e8497d7e9896505e86e3d2e4b14800c4353))

### Fixes

- Middleware: send at most the first 1,024 bytes of a User-Agent ([`3e85110`](https://github.com/vpndetection-io/sdk-php/commit/3e85110c9b5b042299de9cae6ca0e10a53063421))
- Middleware: report a plan gap inside an object, and a misspelled bound, by its path ([`e5d16ef`](https://github.com/vpndetection-io/sdk-php/commit/e5d16eff86625bc172b6e6c94e94972f21df8e55))
- End a download on Guzzle 8 when storage never answers, at the client timeout ([`853be8f`](https://github.com/vpndetection-io/sdk-php/commit/853be8f26e5c1fe0060de34851e15a08763383da))
- Middleware: refuse a skip, ipSelector, onWarn or onError that cannot be called ([`a87da01`](https://github.com/vpndetection-io/sdk-php/commit/a87da01459b10f4e8708d567570d2acabc2047ca))
- End the device poll when a wait runs to its deadline, whatever the clock reads ([`3c97c58`](https://github.com/vpndetection-io/sdk-php/commit/3c97c58af23162cc2f38ef7376abd55f493960ca))
- Middleware: allowBots sends the User-Agent of 8 more named crawlers ([`30a1912`](https://github.com/vpndetection-io/sdk-php/commit/30a1912d5468dd4d1285ac1d41dbab34d8df7d7f))
- Spec 2026.12.23: the API's reference reworded ([`a998e23`](https://github.com/vpndetection-io/sdk-php/commit/a998e238104115061b5257735303f0170321516f))

## 5.2.7 - 2026-12-23

### Fixes

- Middleware: allowBots remembers only a public address ([`f06eda1`](https://github.com/vpndetection-io/sdk-php/commit/f06eda1c096d1571d38fafff9179ef47556dfc08))
- Spec 2026.12.22.2: a spent quota, in place of an allowance ([`855f24f`](https://github.com/vpndetection-io/sdk-php/commit/855f24f7544e23a177eeeb809252f13c2a58bc78))
- Middleware: allowBots sends the User-Agent of 14 more named crawlers ([`7a10bb5`](https://github.com/vpndetection-io/sdk-php/commit/7a10bb5637f92977935ac59125b2fe6c1d8fe5d8))

## 5.2.6 - 2026-12-22

### Fixes

- Spec 2026.12.22: the ISP proxy confidence levels reworded ([`1b72079`](https://github.com/vpndetection-io/sdk-php/commit/1b7207949fd00ddd4ba8ed7347ae7f0944dfd2dd))
- Middleware: warn of a non-public client address once, whatever it is ([`3daacfd`](https://github.com/vpndetection-io/sdk-php/commit/3daacfd26cc3dc1aee0313aabaa930ecf86018f5))
- Judge a zoned IPv6 address without its zone ([`ae0a621`](https://github.com/vpndetection-io/sdk-php/commit/ae0a6211c9deae16ebe2433483477e9855db025e))

## 5.2.5 - 2026-12-21

### Fixes

- Crawler terms: six more bots ([`6443cc0`](https://github.com/vpndetection-io/sdk-php/commit/6443cc0c9c16c1301125a1b14ceb7fbbd32e2a72))
- Middleware: a NaN bound is refused when built ([`a751a5b`](https://github.com/vpndetection-io/sdk-php/commit/a751a5b0bbf8da9b25c744b28c57af3c9a32f56c))
- Crawler terms: six more bots ([`431c979`](https://github.com/vpndetection-io/sdk-php/commit/431c9794e59e585150052d8b4319877b07883cae))

## 5.2.4 - 2026-12-19

### Fixes

- Require guzzle 7.19.1 or 8.8.1, and psr7 2.13.4 ([`0fa1d8a`](https://github.com/vpndetection-io/sdk-php/commit/0fa1d8adcc666cb24de90e826360f362a9f08cb3))
- Crawler terms: seven more bots ([`bae49b8`](https://github.com/vpndetection-io/sdk-php/commit/bae49b84714dd9115b66a0592089e893094b3ac6))
- Crawler terms: Adyen and AlertSite ([`1190fd9`](https://github.com/vpndetection-io/sdk-php/commit/1190fd989c7f6d276a69d30d449f914457f25b0c))
- Crawler terms: four more bots ([`88a954e`](https://github.com/vpndetection-io/sdk-php/commit/88a954ed86a87fa53fec68e81b3bfb8baf84e0d2))
- Capped answer: say the organization's quota is used up ([`90963b6`](https://github.com/vpndetection-io/sdk-php/commit/90963b66b27e49c7af250c614ff55f40bde22526))
- Crawler terms: nine more bots ([`fca64d5`](https://github.com/vpndetection-io/sdk-php/commit/fca64d53d87465c2c110d6b79c1b00bbded169e5))
- Spec 2026.12.14.3: a paid plan answers its own fields ([`7bbb0ab`](https://github.com/vpndetection-io/sdk-php/commit/7bbb0ab9481cd9df4c0bd5da4aae08dc0e589c91))
- Crawler terms: daum/ and www.deadlinkchecker.com ([`17641f1`](https://github.com/vpndetection-io/sdk-php/commit/17641f1b6b18adf0992f3c2c4bf4ec7ad3d64655))
- Spec 2026.12.14: an ISP proxy's medium confidence names no confirmed seller ([`95210f0`](https://github.com/vpndetection-io/sdk-php/commit/95210f08c363d3b683c8c4671a00de72f718d244))
- Middleware: allowBots sends the agents of 5 more crawlers ([`7cb5e61`](https://github.com/vpndetection-io/sdk-php/commit/7cb5e61b967245f2be7038ba76b5082d4d12f9a8))
- Middleware: allowBots sends the agents of 4 more crawlers ([`6d371e4`](https://github.com/vpndetection-io/sdk-php/commit/6d371e48e0847c67318d9b36f4aeac565536fe17))
- Middleware: allowBots sends the agents of 7 more crawlers ([`8e67a27`](https://github.com/vpndetection-io/sdk-php/commit/8e67a2730982b9288907b1495b450f30a5d918f0))
- Cache: one entry for every spelling of an IPv6 address ([`6e97e04`](https://github.com/vpndetection-io/sdk-php/commit/6e97e048e38684a42639a502e1e60dc09962f60a))
- Middleware: allowBots sends the agents of 9 more crawlers ([`44da882`](https://github.com/vpndetection-io/sdk-php/commit/44da88286381e5804a13a77f8c393bb623bcde6b))
- Middleware: allowBots sends the agents of 5 more crawlers ([`0689ec8`](https://github.com/vpndetection-io/sdk-php/commit/0689ec85b9f962f2da2cde7ff6a2e18bf6856bc4))
- Middleware: allowBots sends the agents of 5 more crawlers ([`b88f410`](https://github.com/vpndetection-io/sdk-php/commit/b88f410a90abf03b6ae1c216fd962a2ad47a5f93))
- Spec 2026.12.06: a public proxy flag turns false 90 days after the last sighting ([`1af98fe`](https://github.com/vpndetection-io/sdk-php/commit/1af98fe15a58f5aae84626374980b8432fc44ca8))
- Middleware: allowBots sends the agents of 36 more crawlers ([`ffcca6a`](https://github.com/vpndetection-io/sdk-php/commit/ffcca6a79d240b612c2e1213c71e38f32b63f7e9))

## 5.2.3 - 2026-12-07

### Fixes

- Middleware: hold the spent-quota log and each warning across requests ([`fb43586`](https://github.com/vpndetection-io/sdk-php/commit/fb435861e6880b02f201d8396cdf2f80c81de872))

## 5.2.2 - 2026-12-06

### Fixes

- Spec 2026.12.05.2: a proxy flag turns false 90 days after the last sighting ([`a98c167`](https://github.com/vpndetection-io/sdk-php/commit/a98c167269ca221a8851ab0ba6776a37c3c15325))
- Refuse a batch entry that is not a string before anything is sent ([`326e154`](https://github.com/vpndetection-io/sdk-php/commit/326e15488740339620f5aea332ffb3bf772b22de))
- Refuse a build that ends in a newline before the request ([`8bed80c`](https://github.com/vpndetection-io/sdk-php/commit/8bed80c8f985cc5860a76e8ee3c4dd9032f6ea3f))

## 5.2.1 - 2026-12-05

### Fixes

- Refuse a NaN or infinite cache TTL when the client is built ([`1b62a7a`](https://github.com/vpndetection-io/sdk-php/commit/1b62a7a7334c41cd54c2b75abc01e82beea0fadc))

## 5.2.0 - 2026-12-05

### Features

- ISP Proxy IP: is_ispproxy and ispproxy on every answer ([`d2785b4`](https://github.com/vpndetection-io/sdk-php/commit/d2785b4b21476053f0407b435cadf4813877932c))
- Middleware: log a spent quota (429 quota_exceeded) once a minute ([`e370e6e`](https://github.com/vpndetection-io/sdk-php/commit/e370e6eabed61cf5feab37b2c45a98332f3ff86b))

## 5.1.0 - 2026-11-29

### Features

- Raise CapReachedException for a capped answer, a VPNDetectionException ([`d71c163`](https://github.com/vpndetection-io/sdk-php/commit/d71c1635f5cc98374402c9fa0108a484346cb428))

## 5.0.0 - 2026-11-29

### Breaking changes

- Raise quota_exceeded on a capped answer, and drop trialExpired ([`906cbc1`](https://github.com/vpndetection-io/sdk-php/commit/906cbc1016799f6e7ce22fbe7c9a7761343d92e2))
- Read is_vpn and the AS's type as null where an answer leaves them out ([`160f50e`](https://github.com/vpndetection-io/sdk-php/commit/160f50eaabf055fbb0e6959b0d8d2d7f7fe00cf5))
- Drop VpnDetail::$method ([`76f453c`](https://github.com/vpndetection-io/sdk-php/commit/76f453c993054832f4f2be7a0105475ddef8d75e))
- Middleware: a capped lookup is a failed lookup, logged at error level ([`cce7613`](https://github.com/vpndetection-io/sdk-php/commit/cce761356c7522e8dccd75c74ce7ae4048cb8142))
- Re-pin the spec to 2026.11.29 and stop shipping the generated Authorization class ([`24d1b94`](https://github.com/vpndetection-io/sdk-php/commit/24d1b948673ec8338e3fddc66f6c02c50574eed6))

## 4.23.0 - 2026-11-29

### Features

- Read an answer without is_vpn, and re-pin the spec to 2026.11.28 ([`fde4d35`](https://github.com/vpndetection-io/sdk-php/commit/fde4d35b1b3171375a8472aa7cbf15d863969109))

### Fixes

- Describe the free plan in the spec's words: Free, full answers each day ([`13b7f34`](https://github.com/vpndetection-io/sdk-php/commit/13b7f343ac97c224e5d56992c77eecfb9ba70ff9))

## 4.22.0 - 2026-11-27

### Features

- Read a keyless answer without the AS's type ([`2242893`](https://github.com/vpndetection-io/sdk-php/commit/2242893b9e5344c13d15c49461d11c900dd56ffb))

### Fixes

- Middleware: remember an address's crawler agents across requests ([`3f36978`](https://github.com/vpndetection-io/sdk-php/commit/3f36978d435285a983cc98d9d88f10abc1e87244))

## 4.21.1 - 2026-11-26

### Fixes

- Middleware: a condition on the verdict is no plan gap for a request that sent no agent ([`63d5f5f`](https://github.com/vpndetection-io/sdk-php/commit/63d5f5fcaad720de9457fddff8c72564fb07211a))

## 4.21.0 - 2026-11-26

### Features

- Middleware: allowBots sends only a crawler's User-Agent, at most four an address ([`33a0332`](https://github.com/vpndetection-io/sdk-php/commit/33a0332e805f43ab51eb2425494cae4c67854a15))

## 4.20.1 - 2026-11-25

### Fixes

- README: one paid plan, Data; the entitlement example names it ([`4293691`](https://github.com/vpndetection-io/sdk-php/commit/4293691689f33b58abc27607b5c3ecfd9db50ec3))
- Docblocks: a field on a paid plan, as the spec says it now ([`42979f2`](https://github.com/vpndetection-io/sdk-php/commit/42979f2299a746d5a70af8fcb619d1955558c327))
- Docblock: a plan's key is free or the Data plan's, not a retired plan's ([`d32c1b1`](https://github.com/vpndetection-io/sdk-php/commit/d32c1b1cb785cdf19d6dac409e27c67bb69e6131))
- Spec 2026.11.25: doc comments name a paid plan, the entitlement example the Data plan ([`cf5fd4e`](https://github.com/vpndetection-io/sdk-php/commit/cf5fd4ed99ab4d704c4f2ce90bd0d9d4634b464b))

## 4.20.0 - 2026-11-24

### Fixes

- A condition on a list member, such as pubproxy.protocols or a web row's port, matches any element ([`10a254e`](https://github.com/vpndetection-io/sdk-php/commit/10a254efc2a408dcaa88e108fca305cc355b7fa0))

## 4.19.1 - 2026-11-24

### Fixes

- Refuse a first_seen or last_seen that is not a day on six detail objects ([`52f798b`](https://github.com/vpndetection-io/sdk-php/commit/52f798b5b51b424191ac9f3a7d5e38970b0d946b))

## 4.19.0 - 2026-11-23

### Features

- Send a user agent with a lookup, and let a verified crawler through the middleware ([`68a0777`](https://github.com/vpndetection-io/sdk-php/commit/68a0777f32cdbd9fd74ea9f8d5944ad804ef27d3))

### Fixes

- Require Guzzle 7.15.2 or 8.0.1 and psr7 2.12.3 at the least ([`af51bdc`](https://github.com/vpndetection-io/sdk-php/commit/af51bdc2f456153583346c0f4b106319e4c6215d))
- Re-pin the spec to 2026.11.22 and regenerate the wire layer ([`43870da`](https://github.com/vpndetection-io/sdk-php/commit/43870da3878558ebc7c3a9773e6dd84ff884c1d9))

## 4.18.0 - 2026-11-22

### Features

- Read is_bot and bot on every lookup result ([`85e9a48`](https://github.com/vpndetection-io/sdk-php/commit/85e9a4885f047d9a2be49910b4747a9b6f6cf05e))

### Fixes

- Refuse an AS without its country or RPKI status, as the API always sends them ([`9b961d6`](https://github.com/vpndetection-io/sdk-php/commit/9b961d67892bda7982893adf2ee2e644f6cdfa00))

## 4.17.0 - 2026-11-20

### Features

- Read the network, service, company and abuse members of an answer ([`cec2a2e`](https://github.com/vpndetection-io/sdk-php/commit/cec2a2e8ac54e9c4805b14edb9d1c178a53935ef))
- Re-pin the spec to 2026.11.20: network, service, company and abuse members ([`da6fdce`](https://github.com/vpndetection-io/sdk-php/commit/da6fdce3acaaf550f91db29962c0d5a5def7610d))

### Fixes

- Cache a spent trial's or a reached cap's answer for a minute at most ([`9045862`](https://github.com/vpndetection-io/sdk-php/commit/90458621c197038cd03cc218e318cac748e3fd1c))
- Describe the free trial without a count ([`42541cc`](https://github.com/vpndetection-io/sdk-php/commit/42541cc55d541f159402f39e0a4a60411a9d21dd))

## 4.16.1 - 2026-11-19

### Fixes

- Re-pin the spec to 2026.11.18: a key over plain HTTP is refused ([`5015317`](https://github.com/vpndetection-io/sdk-php/commit/5015317da8b7e0ee1edede35f13cfa76351252ec))

## 4.16.0 - 2026-11-18

### Features

- Hand back vocabulary values as served, and read plan name and cap_reached ([`b3a08d8`](https://github.com/vpndetection-io/sdk-php/commit/b3a08d8b4462761ff5478f00f2c88d4a7dc46db1))

## 4.15.0 - 2026-11-15

### Features

- Re-pin the spec to 2026.11.14: is_bogon on every answer, and provider_name beside each provider ([`943ce13`](https://github.com/vpndetection-io/sdk-php/commit/943ce139439f45549adcc0dd0eba1a74a692ad5b))

### Fixes

- Name the SDK in object storage's User-Agent, and send the bare version ([`d29138e`](https://github.com/vpndetection-io/sdk-php/commit/d29138ed31f182994f74e571c19cf2bba43c9a96))
- README: format windowEnd before echoing it ([`2b9c0a2`](https://github.com/vpndetection-io/sdk-php/commit/2b9c0a2fefb685daac2e1adbb45445e661154ab1))
- Say that a batch request of one address is answered as its lookup ([`32cf4e3`](https://github.com/vpndetection-io/sdk-php/commit/32cf4e367982820d44afa1afee7c7832dab7056c))
- Re-pin the spec to 2026.11.12: plainer words on the 401 and the batch rate limit ([`161d180`](https://github.com/vpndetection-io/sdk-php/commit/161d180478b7e875be349fb750345df8457e04b5))

## 4.14.1 - 2026-11-11

### Fixes

- Say the free plan's daily trial, never a trial key, and re-pin the spec ([`9df51cb`](https://github.com/vpndetection-io/sdk-php/commit/9df51cb821cfbf8dc9435d6ba9e48550542ec59b))
- Say Unlimited, the free plan, never the Unlimited tier ([`82040dc`](https://github.com/vpndetection-io/sdk-php/commit/82040dc5bec3967a604bb51b2bfeea0c2fc40222))

## 4.14.0 - 2026-11-11

### Features

- Add trialExpired for a trial key's answers, and re-pin the spec ([`bd8508d`](https://github.com/vpndetection-io/sdk-php/commit/bd8508dbd4c388589d41fd18a98340340a1b5ef8))

## 4.13.2 - 2026-11-11

### Fixes

- Name the Unlimited tier and its terms, and re-pin the spec ([`49563ff`](https://github.com/vpndetection-io/sdk-php/commit/49563ffad26ce785d94717a49f9f48a9cd6c9c79))

## 4.13.1 - 2026-11-11

### Fixes

- Re-pin the spec's 2026.11.11 rebuild: plainer words on lookups without a key ([`04432f8`](https://github.com/vpndetection-io/sdk-php/commit/04432f864f33fc9b1fb0cb26c4c7dbe0e3f65371))

## 4.13.0 - 2026-11-11

### Features

- Re-pin the spec to 2026.11.11: a lookup without a key answers more ([`4f90272`](https://github.com/vpndetection-io/sdk-php/commit/4f90272ec6c03d87c6fa31b4ef36977d76168e7c))

## 4.12.0 - 2026-11-07

### Features

- Download the build a database.updated webhook names ([`dbe67a8`](https://github.com/vpndetection-io/sdk-php/commit/dbe67a866be0e8c30380643ff1acc4c321178424))

### Fixes

- Re-pin the spec to 2026.11.05: the download's build parameter ([`d6583b2`](https://github.com/vpndetection-io/sdk-php/commit/d6583b291511f545513acd5f3a13304770926ba3))
- Re-pin the spec to 2026.11.03: a proxy flag keeps its last values ([`fda865e`](https://github.com/vpndetection-io/sdk-php/commit/fda865e9839818b4bce8c0b05ec3709849e4dbe1))
- Re-pin the spec to 2026.11.02: ID and IDs in its descriptions ([`84ca020`](https://github.com/vpndetection-io/sdk-php/commit/84ca02025a610404c02189791ec0d1314835b83e))
- Re-pin the spec to 2026.11.02: two spent-allowance messages ([`dded6c6`](https://github.com/vpndetection-io/sdk-php/commit/dded6c60c664e88658399cba620600c63fce399b))

## 4.11.3 - 2026-11-02

### Fixes

- Refuse a bad per-call retry count or batch concurrency where it is set ([`c21d772`](https://github.com/vpndetection-io/sdk-php/commit/c21d772b2c6069266e81417a9c242363b1b43540))

## 4.11.2 - 2026-10-30

### Fixes

- Read a lowercase t or z in a date-time, and refuse a final newline ([`71f7fab`](https://github.com/vpndetection-io/sdk-php/commit/71f7fab3c21eed3044e52593ab0a21fadbe9761d))

## 4.11.1 - 2026-10-26

### Fixes

- Re-pin the spec to 2026.10.25: Retry-After on myip's 429 ([`08ac4d2`](https://github.com/vpndetection-io/sdk-php/commit/08ac4d29ac49404d3c2aaa8430b7af551f93eb8f))

## 4.11.0 - 2026-10-21

### Features

- Add oauth->register: dynamic client registration (RFC 7591) ([`fbed057`](https://github.com/vpndetection-io/sdk-php/commit/fbed057d9ee322eed720b38767b672155cfd67ad))

### Fixes

- Refuse an answer whose member has the wrong type or is not a real date ([`13b13eb`](https://github.com/vpndetection-io/sdk-php/commit/13b13eb847147d2305766a15d00f7b7d84af526c))
- Trim the API key, refuse a control character in it, and read no impossible date ([`3e8bd18`](https://github.com/vpndetection-io/sdk-php/commit/3e8bd18287c23a5159f329e00cf80653a6e7041f))

## 4.10.0 - 2026-10-20

### Features

- Read open on databases and downloads, and mark vpn.method deprecated ([`7727a32`](https://github.com/vpndetection-io/sdk-php/commit/7727a322b5ba997f446afa6e37d6ab8e16ca6fcf))
- Add Location and Asn to lookup results, a bogon's included ([`ff2c5ac`](https://github.com/vpndetection-io/sdk-php/commit/ff2c5acf193e3992167c897f61b06832f5b867e5))

## 4.9.0 - 2026-10-19

### Features

- Re-pin the spec to 2026.10.19: num_ports and num_proxies in the pubproxy detail ([`37e7e86`](https://github.com/vpndetection-io/sdk-php/commit/37e7e86d0d6b7e1c6453640307948c1c61b598f1))

### Fixes

- Fail a transfer Guzzle cuts short as a network error ([`19dabdb`](https://github.com/vpndetection-io/sdk-php/commit/19dabdb819dca022a6a27b13d59420fd803ba821))

## 4.8.0 - 2026-10-18

### Features

- Re-pin the spec to 2026.10.18: isPubproxy and the pubproxy detail ([`6507791`](https://github.com/vpndetection-io/sdk-php/commit/650779111523f30d87a06eaf3cf4c1cbeb9b4ed5))

## 4.7.0 - 2026-10-17

### Features

- Re-pin the spec to 2026.10.16: dynamic client registration ([`15c20a9`](https://github.com/vpndetection-io/sdk-php/commit/15c20a94f59ba8ad287518135fb868f8e548ece4))

## 4.6.2 - 2026-10-16

### Fixes

- Re-pin the spec to 2026.10.15: descriptions in US spelling ([`f8a63c2`](https://github.com/vpndetection-io/sdk-php/commit/f8a63c2975e950821760ceca97efdfc006ec10bb))

## 4.6.1 - 2026-10-15

### Fixes

- Retry an unreadable answer to OAuth discovery and device authorization ([`4a2c426`](https://github.com/vpndetection-io/sdk-php/commit/4a2c4263221f9a6f1d02c855ea9aa0283040a362))

## 4.6.0 - 2026-10-13

### Features

- Keep answers in a PSR-16 cache that outlives the client ([`5be7caf`](https://github.com/vpndetection-io/sdk-php/commit/5be7caf48a9cb9a8ef194dd474e07c5f324dfa4e))

## 4.5.2 - 2026-10-10

### Fixes

- Re-pin the spec to 2026.10.09: rotating a key needs apikeys.reveal ([`3fcc857`](https://github.com/vpndetection-io/sdk-php/commit/3fcc857d7a0aa718274821c84232f4ed531b2167))

## 4.5.1 - 2026-10-07

### Fixes

- Retry an answer a call cannot read, as a server_error ([`cf5e56f`](https://github.com/vpndetection-io/sdk-php/commit/cf5e56fbc92ea0efcdfe26e122abd3d61c7e8c52))
- Read a Retry-After as seconds or an HTTP date, and nothing else ([`3271dfc`](https://github.com/vpndetection-io/sdk-php/commit/3271dfcc833a5d2d58ebc285a7f8a85434fd74d5))

## 4.5.0 - 2026-10-04

### Features

- Add the authorization code sign-in, with PKCE ([`aa8cd99`](https://github.com/vpndetection-io/sdk-php/commit/aa8cd99699c5ffa5e78386fd60a5eb8c52ba6c8c))

## 4.4.3 - 2026-10-04

### Fixes

- Re-pin the spec to 2026.10.03: metadata needs no license ([`a4b48c2`](https://github.com/vpndetection-io/sdk-php/commit/a4b48c2010d12f7146311d2c342121dbf11bb273))

## 4.4.2 - 2026-09-29

### Fixes

- Recognize 26 more reserved ranges as bogons, as the API does ([`3c99a7d`](https://github.com/vpndetection-io/sdk-php/commit/3c99a7dd7a6d594966d10de0608976809cfb9046))

## 4.4.1 - 2026-09-28

### Fixes

- Judge an IPv4-mapped address as the IPv4 address it carries ([`6693753`](https://github.com/vpndetection-io/sdk-php/commit/66937539d1ab0909b35a3582f40e8d227e0158d9))

## 4.4.0 - 2026-09-27

### Features

- Re-pin the spec to 2026.09.26, adding clientIdMetadataDocumentSupported ([`e1a62ad`](https://github.com/vpndetection-io/sdk-php/commit/e1a62ad593202006f3f0ca1668a3a37d00584a56))

## 4.3.2 - 2026-09-23

### Fixes

- Bound Retry-After and the poll's sleep, refuse a timeout where set ([`4910526`](https://github.com/vpndetection-io/sdk-php/commit/4910526d042551f648ea5f0e123a1aa24a23afe6))
