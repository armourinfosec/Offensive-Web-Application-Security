# Rate Limiting in Web App

Rate limiting controls how many requests a client can make to a web app or API within a set time window, such as “100 requests per minute per IP or API key”. It is critical for protecting app resources, preventing abuse, and ensuring reliable performance — especially for endpoints like login, search, or expensive reports.

## Why rate limiting matters for web apps

Most web apps expose high-value endpoints that must be defended from brute-force, scraping, or denial of service attacks. Middleware-based rate limiting lets you tailor limits for different endpoints, user tiers, and usage profiles in ways cloud edge platforms cannot.

## Where to implement rate limiting

Application-level rate limiting is typically enforced by middleware or request interceptors in frameworks like Express (Node.js), ASP.NET Core, Django, or Spring.

- **Express.js example:** Use `express-rate-limit` middleware to control requests per user or IP per minute.

- **ASP.NET Core:** Use built-in `AddRateLimiter` service and policy-based limiters for each controller or route.

- **Django/Spring:** Add custom middleware or existing packages to guard critical endpoints based on user identity, IP, or API key.

## Common implementation choices:

- Per IP address (basic abuse control)

- Per user/account (protect key resources)

- Per API key/client ID (tiered plans)

- Per endpoint (e.g., tighter controls for `/login` and `/search`)

- Combination keys (IP + user-agent or fingerprint for added precision)


## Core algorithms for app-level rate limiting

Algorithm choices for app-level are similar to general approaches:

- **Fixed window**: Best for simple needs, but can allow short bursts at window boundary.

- **Sliding window**: Reduces burst risk at window edges using rolling time slots.

- **Token bucket**: Allows short bursts up to bucket size, with a regular refill rate.

- **Leaky bucket**: Smooths requests to a consistent flow, ideal for backend stability.

> In most frameworks, third-party packages let you pick and configure these algorithms with minimal code.

## Handling limit breaches and informing clients

### When clients exceed limits:

- Return HTTP 429 "Too Many Requests" and include headers like `X-RateLimit-Remaining`, `Retry-After` (or new standards: `RateLimit-Remaining`, `RateLimit-Reset`).

- Optionally, slow down requests instead of blocking to keep legitimate users online (`express-slow-down`, async throttling).

> Document your limits and headers so users can implement smart retries and avoid sudden service outages.

## Best practices (2025)

- **Monitor and analyze real traffic.** Use metrics to set and refine limits per endpoint or per user group.

- **Segment limits by user tiers (free, paid, partner)** using API keys or account roles.

- **Define different limits for expensive or sensitive endpoints** such as login or file upload.

- **Offer dynamic/adaptive limits** to respond to spikes, errors, or special events without manual intervention.

- **Log limit breaches and set up alerts** to detect attacks or rapidly evolving usage patterns.

- **Communicate limit info via headers and dashboards** for transparent API usage and better developer experience.


## Example: Express.js fixed window limiter

```js
const rateLimit = require("express-rate-limit");
const limiter = rateLimit({
  windowMs: 1 * 60 * 1000, // 1 minute
  max: 100, // limit each IP to 100 requests per window
  message: "Too many requests, please try again later.",
  standardHeaders: true, // adds RateLimit-* headers
  legacyHeaders: false,
});
app.use("/api/", limiter);
```

This will enforce a limit of 100 requests per minute per IP, returning HTTP 429 to offenders with helpful headers.

## Application-level architecture

- Use an in-memory or distributed store (Redis/Memcached) for tracking user counters.

- Apply logic in middleware before business logic runs.

- Protect sensitive routes first (login, registration, password reset).

- Tune and monitor limit policies over time for fairness and security.

```bash
vim Emails.txt
```

```bash
canyon.fox37@mail.com
lotus.sky92@inbox.com
river.tea84@gmail.com
mint.cloud59@yahoo.com
tiger.lamp73@outlook.com
moon.cable3@proton.me
falcon.star41@mailbox.org
piano.stone7@gmail.com
jungle.cup66@outlook.com
olive.train58@yahoo.com
quartz.hen94@mail.com
radar.leaf33@inbox.com
pixel.wind81@proton.me
nova.chair60@mailbox.org
rocket.tea9@gmail.com
candle.wolf2@yahoo.com
salsa.tree77@outlook.com
velvet.bus43@mail.com
himalaya.ink4@proton.me
pepper.boat95@gmail.com
cobra.desk28@mail.com
laser.ant70@outlook.com
maple.wall53@yahoo.com
neon.cloud39@mailbox.org
sakura.bridge7@mail.com
granite.fox62@gmail.com
lemon.gear44@proton.me
oasis.ring18@inbox.com
polar.berry79@mail.com
orbit.wave63@yahoo.com
echo.vase25@outlook.com
tulip.rocket3@gmail.com
marble.kite57@mailbox.org
coral.lamp88@mail.com
iris.stone31@proton.me
binary.moon69@gmail.com
chestnut.wind24@yahoo.com
pixel.tree86@mail.com
tunnel.lotus8@outlook.com
python.hill52@inbox.com
mango.swan47@mail.com
cactus.gear73@gmail.com
radar.rose15@proton.me
flute.wolf96@mail.com
voyage.leaf22@yahoo.com
marigold.ink4@mailbox.org
galaxy.root68@gmail.com
citrus.rail39@outlook.com
prairie.bee71@mail.com
vector.shell26@proton.me
puzzle.wren54@mail.com
cobalt.seed83@gmail.com
beacon.lotus9@mailbox.org
walnut.star45@yahoo.com
velcro.moon99@mail.com
harbor.twig21@outlook.com
signal.nest64@gmail.com
quartz.wave32@mail.com
krypton.fern57@proton.me
satellite.ink6@mail.com
lantern.fox74@gmail.com
cereal.gate28@outlook.com
igloo.drum83@mail.com
carbon.lily50@yahoo.com
bamboo.wind11@inbox.com
rocket.fern92@mailbox.org
meteor.sail5@mail.com
horizon.bee36@gmail.com
velvet.crow69@proton.me
delta.kite40@mail.com
signal.pear13@yahoo.com
lotus.worm77@mailbox.org
crystal.gate58@mail.com
harbor.leaf8@gmail.com
echo.stone29@outlook.com
orbit.drum61@mail.com
prairie.crow87@yahoo.com
vector.pond48@mailbox.org
saddle.wren19@proton.me
binary.swan73@mail.com
circuit.fern9@gmail.com
quartz.lamp34@mail.com
maple.shell52@outlook.com
clover.rail89@mailbox.org
polar.twig17@mail.com
tunnel.wisp66@yahoo.com
beacon.frog25@inbox.com
summit.gate4@mail.com
echo.lotus93@gmail.com
pixel.crow37@mailbox.org
falcon.pear68@mail.com
harbor.seed41@proton.me
marble.worm82@mail.com
rocket.reed59@yahoo.com
orbit.twig7@mailbox.org
coral.post45@mail.com
inbox.star88@gmail.com
notify.cloud31@mail.com
spam.filter64@mailbox.org
mailbox.gate9@outlook.com
```

```bash
vim Passwords.txt
```

```bash
Canyon!Fox37_mail
Lotus#Sky92@inbox
River_Tea84@Mail
Mint*Cloud59_Email
Tiger&Lamp73.in
Moon3!Cable_box
Falcon+Star41.mail
Piano7%Stone_inbx
Jungle@Cup66-sec
Olive$Train58_M
Quartz!Hen94mail
Radar#Leaf33post
Pixel_Wind81@id
Nova&Chair60mbx
Rocket9*Tea_inbx
Candle2@Wolf.msg
Salsa!Tree77mail
Velvet#Bus43bx
Himalaya4%Ink.in
Pepper&Boat95bx
Cobra!Desk28em
Laser#Ant70Box
Maple_Wall53eId
Neon&Cloud39mx
Sakura7*BridgeM
Granite@Fox62bx
Lemon$Gear44em
Oasis!Ring18id
Polar#Berry79bx
Orbit_Wave63bx
Echo&Vase25msg
Tulip3*RocketM
Marble@Kite57bx
Coral$Lamp88em
Iris!Stone31bx
Binary#Moon69m
Chestnut_Wind24
Pixel&Tree86bx
Tunnel8*LotusM
Python@Hill52bx
Mango$Swan47em
Cactus!Gear73bx
Radar#Rose15mb
Flute_Wolf96bx
Voyage&Leaf22m
Marigold4*InkM
Galaxy@Root68bx
Citrus$Rail39em
Prairie!Bee71bx
Vector#Shell26m
Puzzle_Wren54bx
Cobalt&Seed83m
Beacon9*LotusB
Walnut@Star45bx
Velcro$Moon99m
Harbor!Twig21bx
Signal#Nest64m
Quartz_Wave32bx
Krypton&Fern57
Satellite6*Ink
Lantern@Fox74bx
Cereal$Gate28m
Igloo!Drum83bx
Carbon#Lily50m
Bamboo_Wind11m
Rocket&Fern92bx
Meteor5*SailBx
Horizon@Bee36m
Velvet$Crow69m
Delta!Kite40bx
Signal#Pear13m
Lotus_Worm77bx
Crystal&Gate58
Harbor8*LeafBx
Echo@Stone29bx
Orbit$Drum61m
Prairie!Crow87
Vector#Pond48m
Saddle_Wren19m
Binary&Swan73m
Circuit9*FernBx
Quartz@Lamp34m
Maple$Shell52m
Clover!Rail89m
Polar#Twig17bx
Tunnel_Wisp66m
Beacon&Frog25m
Summit4*GateBx
Echo@Lotus93bx
Pixel$Crow37m
Falcon!Pear68m
Harbor#Seed41m
Marble_Worm82m
Rocket&Reed59m
Orbit7*TwigBx
Coral@Post45id
Inbox!Star88em
Notify#Cloud31
Spam&Filter64!
MailBox9*Gate!
```

## References

- [RFC 6585 §4 — 429 Too Many Requests](https://www.rfc-editor.org/rfc/rfc6585.html#section-4)
- [RFC 9110 §10.2.3 — the `Retry-After` header field](https://www.rfc-editor.org/rfc/rfc9110.html#name-retry-after)
- [OWASP API Security Top 10:2023 — API4 Unrestricted Resource Consumption](https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/)
- [OWASP Cheat Sheet — Denial of Service](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)
- [OWASP WSTG — 4.4.3 Testing for Weak Lock Out Mechanism (WSTG-ATHN-03)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/03-Testing_for_Weak_Lock_Out_Mechanism)
- [CWE-770 — Allocation of Resources Without Limits or Throttling](https://cwe.mitre.org/data/definitions/770.html)
- [CWE-307 — Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html)

---

## Related
- [[Authentication-Testing]] — rate limits guard login/brute force
- [[Business-Logic-Vulnerabilities]] — missing limits as logic flaw
- [[Misconfiguration-Vulnerabilities]] — absent rate limiting as misconfig
- [[Web-Application-Penetration-Test]] — category hub
