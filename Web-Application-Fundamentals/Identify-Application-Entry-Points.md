# Identify Application Entry Points

Identifying application entry points is OWASP WSTG activity **WSTG-INFO-06** — walking the application while recording every request and response so that you finish with a complete, testable inventory of the places attacker-controlled data enters.

> [!warning] Authorized use only
> Entry-point mapping means intercepting, replaying and tampering with live traffic. Do it only against systems you own or have written authorization to test.

---

## Overview

WSTG states the test objective plainly:

> Identify possible entry and injection points through request and response analysis.

Everything that comes after in a web test — injection, access control, business logic — depends on this step being done properly. If a parameter never made it into your inventory, it never gets tested, and an untested parameter is where the finding you missed lives.

The three preceding steps feed into this one:

| Step | Produces | Note |
| --- | --- | --- |
| Endpoint discovery | The list of URLs the app answers | [[Endpoint]] |
| Parameter discovery | The keys each URL accepts | [[Parameter]] |
| Input-vector review | The channels those keys arrive on | [[Methods-of-Giving-Input-in-Web-Applications]] |
| **Entry-point identification** | **A structured inventory ready for testing** | *this note* |

---

## Methodology

1. **Configure an intercepting proxy first.** Nothing counts until it is recorded. Route the browser through Burp or ZAP before you touch the application — see [[Proxy]] and [[Burp-Suite]].
2. **Walk the application as a real user would.** Register, log in, use every feature, complete every multi-step flow to its end, log out. Do not skip the boring screens; hidden fields hide in boring screens.
3. **Walk it again with a second role.** An admin account, a low-privilege account, and an unauthenticated session each expose a different set of entry points. Record them separately — the diff between roles is the raw material for access-control testing.
4. **Trap and read every request.** For each one, note the method, the parameters, whether it is authenticated, whether it is part of a multi-step process, and whether TLS is in use.
5. **Read the responses too.** Entry points are also created by what comes back: a `Set-Cookie` you can tamper with, a redirect target you can influence, an error that leaks a path.
6. **Add what the proxy could not see.** Crawl for unlinked routes ([[Endpoint]]), guess hidden parameters ([[Parameter]]), and mine JavaScript bundles ([[Analyzing-JavaScript-Files]]).
7. **Record everything in one inventory** and only then start testing. WSTG is explicit that this phase "must be undertaken before any of the actual testing can commence".

---

## What to look for in requests

Drawn from the WSTG-INFO-06 checklist:

- **Where `GET` is used and where `POST` is used.** The split tells you what the developer considered state-changing — and mismatches (state change over `GET`) are findings in their own right, see [[Cross-site-Request-Forgery-(CSRF-XSRF)]].
- **Every parameter in a `POST` body.** These are invisible without a proxy.
- **Hidden parameters especially.** `<input type="hidden">` fields carry state, quantities, prices and identifiers the developer never expected anyone to change. Altering them frequently changes which page loads next, what data it contains, and what access is granted.
- **Every parameter in the query string**, i.e. everything after the `?`.
- **The full parameter set of the query string**, remembering that separators are not always `&` — `~`, `:`, `;` and application-specific encodings all appear in the wild.
- **Encoded or encrypted parameters.** You still record them; you work out later which ones the application actually processes.
- **Methods beyond `GET`/`POST`.** `PUT`, `DELETE`, `PATCH` on REST services are comparatively rarely hardened. See [[HTTP-Methods-API-Endpoint-vs-Server-Level]].
- **Custom or unusual headers**, e.g. `debug: false`. A header the framework reads is an entry point exactly like a query parameter.

## What to look for in responses

- **Where cookies are set, modified or added** (`Set-Cookie`) — each cookie is an input on the next request.
- **Redirects (`3xx`)**, `4xx` codes — `403 Forbidden` in particular — and `500` errors returned by *unmodified* requests. These mark boundaries in the application worth pushing on.
- **Interesting response headers.** `Server: BIG-IP`, for instance, indicates load balancing: if one backend behind the balancer is misconfigured, you may need repeated requests to land on it.

---

## The entry-point inventory

Keep the inventory in a spreadsheet or a Markdown table alongside the engagement notes. WSTG suggests recording the requested page (plus the proxy's request number for future reference), the interesting parameters, the request type, whether access is authenticated, whether TLS is used, whether it is part of a multi-step process, whether WebSockets are involved, and any other relevant notes.

A practical column set:

| # | Endpoint | Method | Parameters | Location | Auth | Multi-step | Suspected class | Tested |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 12 | `/search.php` | GET | `q`, `lang` | query | no | no | XSS, SQLi | ☐ |
| 13 | `/profile.php` | GET | `id` | query | yes | no | IDOR, SQLi | ☐ |
| 14 | `/login.php` | POST | `username`, `password` | body | no | no | authn bypass | ☐ |
| 15 | `/checkout` | POST | `price` (hidden), `qty` | body | yes | yes (3 steps) | business logic | ☐ |
| 16 | `/api/v1/users` | GET | `role` | query | yes | no | access control | ☐ |

The `Tested` column is what turns a map into an audit trail. Cross-reference it against [[Web-Application-Fundamentals/Checklist|Checklist]] so every entry point is walked through every applicable test.

> [!tip] Diff the inventory between roles
> Build one inventory per privilege level, then diff them. Any endpoint present for the admin role and absent for the low-privilege role is a direct access-control test case — request it with the low-privilege session and see what happens. [[Autorize-Burp-Suite-extension]] automates exactly this comparison.

---

## Tooling

### Intercepting proxy — the primary tool

The proxy is not optional for this activity: `POST` bodies, hidden fields and custom headers are only visible there. Burp's site map accumulates the inventory automatically as you browse — see [[Target-Tab-in-Burp-Suite]].

### Crawling and parameter discovery

Fill the gaps the manual walk left behind:

```bash
# Query-carrying URLs, including endpoints only referenced from JavaScript
katana -u https://target.tld/ -jc -silent -f qurl
```

```bash
# Extract form/input/textarea/select elements as JSONL — hidden fields included
katana -u https://target.tld/ -fx -jsonl -silent
```

```bash
# Guess parameters the HTML never mentions
arjun -u https://target.tld/profile.php
```

`-fx` is the katana flag that directly serves this activity: it enumerates form structure rather than just URLs, which is what you need to record hidden inputs. Full flag references are in [[Endpoint]] and [[Parameter]].

### OWASP Attack Surface Detector

WSTG-INFO-06 recommends the **Attack Surface Detector (ASD)** when source code is available. ASD inspects the source rather than the running app, and therefore uncovers:

- endpoints of the application and the parameters each accepts, with their data types;
- **unlinked endpoints a spider cannot reach**;
- optional parameters completely unused by the client-side code;
- the *change* in attack surface between two versions of an application.

It ships as a plugin for both ZAP and Burp Suite, plus a command-line tool. The CLI exports the attack surface as JSON that the ZAP and Burp plugins can then import — useful when the client will share a JSON export but not the source itself.

```bash
java -jar attack-surface-detector-cli-1.3.5.jar <source-code-path> [flags]
```

Example output shape from the WSTG documentation, run against OWASP RailsGoat:

```text
Beginning endpoint detection for '<...>/railsgoat' with 1 framework types
Using framework=RAILS
[0] GET: /login (0 variants): PARAMETERS={url=name=url, paramType=QUERY_STRING, dataType=STRING}; FILE=/app/controllers/sessions_controller.rb (lines '6'-'9')
[1] GET: /logout (0 variants): PARAMETERS={}; FILE=/app/controllers/sessions_controller.rb (lines '33'-'37')
[2] POST: /forgot_password (0 variants): PARAMETERS={email=name=email, paramType=QUERY_STRING, dataType=STRING}; FILE=/app/controllers/password_resets_controller.rb (lines '29'-'38')
[7] DELETE: /sessions/{id} (0 variants): PARAMETERS={}; FILE=/app/controllers/sessions_controller.rb (lines '33'-'37')
```

The file-and-line reference on every row is what makes this valuable: each entry point comes pre-linked to the code that handles it, which shortens the path from "entry point" to "root cause". See [[Source-Code-Review-Methodology]] for the follow-through.

> [!note] Version note
> The command above uses the version named in the WSTG page. Check <https://github.com/secdec/attack-surface-detector-cli/releases> for the current release and adjust the JAR name accordingly.

---

## Common misses

| Missed entry point | Why it gets missed | How to catch it |
| --- | --- | --- |
| Hidden form fields | Invisible in the rendered page | Read the proxy, or `katana -fx` |
| Cookies as input | Treated as "session plumbing" | Tamper each cookie value once |
| Custom headers (`X-…`, `debug`) | Never appear in the UI | Grep JS bundles; Param Miner-style header guessing |
| Multi-step flow intermediates | Only reachable in sequence | Complete every wizard to the end while proxying |
| Unauthenticated variants of authed routes | Only browsed while logged in | Replay each request with the session stripped |
| API routes behind the SPA | Not linked from HTML | `katana -jc`, JS analysis, source maps |
| File-upload metadata | Only the file content is considered | Filename, `Content-Type`, and part name are all inputs |
| `PUT` / `DELETE` / `PATCH` | Browser never issues them | Enumerate methods explicitly per route |

---

## Detection

From the defender's side, a thorough entry-point mapping pass looks like a slow, human-paced, *complete* traversal of the application from one client — every route touched once, in a sensible order, with a browser-shaped `User-Agent`, followed by a burst of near-identical replayed requests as the tester moves into Repeater.

The useful signals are not the crawl itself but what follows: unknown parameters appearing on known routes, requests carrying methods the route does not implement, and the same endpoint being requested by two different session identifiers in quick succession.

---

## References

- OWASP WSTG-INFO-06: Identify Application Entry Points — <https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/06-Identify_Application_Entry_Points>
- OWASP Attack Surface Detector, Burp plugin wiki — <https://github.com/secdec/attack-surface-detector-burp/wiki>
- Attack Surface Detector CLI releases — <https://github.com/secdec/attack-surface-detector-cli/releases>
- katana — <https://github.com/projectdiscovery/katana>
- Arjun — <https://github.com/s0md3v/Arjun>

---

## Related

- [[Methods-of-Giving-Input-in-Web-Applications]] — the input channels that become entry points.
- [[Parameter]] — discovering and prioritising the parameters each entry point accepts.
- [[Endpoint]] — crawling and content discovery that feed this inventory.
- [[Web-Application-Endpoints]] — the classes of endpoint you will be cataloguing.
- [[Analyzing-JavaScript-Files]] — mining bundles for entry points no crawl will reach.
- [[Burp-Suite]] — the intercepting proxy this activity depends on.
- [[Target-Tab-in-Burp-Suite]] — where the site map accumulates as you walk the app.
- [[Autorize-Burp-Suite-extension]] — diffing entry points across privilege levels.
- [[Methodology/Readme|Methodology]] — where this step sits in the overall test.
- [[Web-Application-Fundamentals/Checklist|Checklist]] — driving each catalogued entry point through the test cases.
- [[Source-Code-Review-Methodology]] — the white-box counterpart to request/response analysis.
