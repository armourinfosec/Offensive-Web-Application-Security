# Recon and Attack Surface Mapping

A capstone that produces the artefact every other capstone depends on and nobody budgets time for: a complete, evidenced map of one target's attack surface — hosts, routes, parameters, technologies, identities and trust boundaries — delivered before a single payload is sent.

> [!warning] Authorized use only
> Reconnaissance feels passive and often is not. Subdomain brute-forcing, content discovery and
> parameter mining generate real traffic against real infrastructure, and archive and certificate
> sources will happily hand you assets that belong to somebody who never authorised you. Run the
> active portions of this capstone **only** against the loopback targets described below, or
> against a bug-bounty programme whose written scope explicitly permits them. Reading a scope
> document is part of this exercise, not a preliminary to it.

**Type:** Capstone · **Targets:** DVWA and Juice Shop on loopback, plus a paper exercise against a real, in-scope bug-bounty programme · **Difficulty:** Intermediate–Advanced · **Time:** ~10–12 h · **OWASP:** Applies across all categories

## Overview

Ask a tester why an assessment found nothing and the honest answer is almost always the same: they tested the part of the application they could see. The vulnerable endpoint was on the admin subdomain, or behind a feature flag, or in the `/v1` API that the mobile client still uses, or reachable only through a parameter the UI never sends. None of it was hidden. It just was not on the map, because there was no map.

Recon is therefore not a preliminary phase. It is the phase that **sets the ceiling on every finding you can possibly make**, and its output is a document, not a feeling. This capstone treats it that way: the deliverable is the map, judged on completeness and evidence, and no exploitation happens at all.

Two disciplines separate this from running a tool chain:

- **Every asset carries its provenance.** How you found it, when, and what evidence supports it. An inventory you cannot defend is an inventory the client will not act on.
- **Every asset carries a scope verdict.** In, out, or unclear — decided before you touch it, not after you find something interesting on it.

### Threat model — what an attacker maps

An attacker builds five layers, and each one only makes sense on top of the one before.

| Layer | Question | Typical yield |
| --- | --- | --- |
| **Hosts and origins** | What does this organisation expose? | Forgotten staging, admin panels, old marketing sites, dev environments |
| **Technologies and versions** | What is it built from? | Known-vulnerable components, framework-specific attacks, default paths |
| **Routes and endpoints** | What can be requested? | Unlinked admin routes, old API versions, debug handlers |
| **Parameters and inputs** | What can be sent? | Hidden parameters, headers the app reads, undocumented fields |
| **Identities and trust** | Who can be, and what do the parts trust? | Role model, session mechanics, inter-component assumptions |

The fifth layer is the one that separates a professional map from a tool dump. Two applications with identical route lists are entirely different targets if one trusts a header from its proxy and the other does not.

## Scope & Rules of Engagement

### Target selection

Run this capstone twice, in two modes, because the skills are different.

- **Active mode** — DVWA and Juice Shop on loopback. Every technique in this note may be run in full. This is where you learn the tools and calibrate what "complete" feels like.
- **Paper mode** — one real bug-bounty programme, chosen for a clearly written scope. Here you practise the harder half: reading the scope, classifying assets against it, and stopping. Do **not** run active discovery against it unless its policy explicitly permits the specific technique, and even then respect its rate limits. Read Bug Bounty Program Scope first, and take it seriously.

> [!important] Verification boundary
> The tool invocations below are **illustrative** and were not executed against any external target
> while writing this note. Output formats change between releases; run `--help` for your build
> before relying on a flag. Everything active must be pointed at loopback.

### Environment

```bash
ss -ltn | grep -E ':(3000|8081)\b' || echo 'both free'
docker run -d --name dvwa      -p 127.0.0.1:8081:80   vulnerables/web-dvwa
docker run -d --name juiceshop -p 127.0.0.1:3000:3000 bkimminich/juice-shop
```

Set up a working directory with one file per layer, because the map is built incrementally and merged:

```bash
mkdir -p recon/{hosts,routes,params,tech,evidence}
```

### Rules of engagement

| Item | Value for this capstone |
| --- | --- |
| In scope (active) | `127.0.0.1:3000` and `127.0.0.1:8081` only. |
| In scope (paper) | Reading the programme's public scope, policy and published assets. Nothing sent. |
| Out of scope | Every host you did not start yourself, unless a written scope says otherwise. |
| Permitted | `ffuf`, `arjun`, `curl`, `httpie`, `mitmproxy`, `python3`, and any ProjectDiscovery tool you have installed, against loopback. |
| Prohibited | Active discovery against third parties. Credential stuffing. Anything against an asset you classified "unclear". |
| Rate discipline | Even on loopback, keep concurrency modest — a discovery run that crashes the target invalidates your own results. |
| Time box | 10–12 hours. |
| Reset point | None needed; nothing here writes. If something does write, it belongs in a different capstone. |

> [!note] Tooling
> Burp Suite is **not installed on the authoring host**; its Target site map and Discover Content
> function are the conventional route and are documented at
> [PortSwigger](https://portswigger.net/burp/documentation). The course covers the equivalent
> workflow in [[Tooling/Burp-Suite/Target-Tab-in-Burp-Suite|Target Tab in Burp Suite]].
> `ffuf`, `arjun`, `curl`, `httpie` and `mitmproxy` **are** installed and cover every step below.
> The ProjectDiscovery toolchain is documented under
> ProjectDiscovery —
> use it where you have it, and note in your report which tools were and were not available, because
> tool availability bounds coverage and a reader deserves to know.

## Methodology

### Pass 0 — Read the scope and write your own version of it (~0.5 h)

Before anything else, write down: what is in scope, what is out, which techniques are permitted, what the rate limits are, and what you will do if you find something on an asset you cannot classify. Then keep that document open, because the temptation to drift is strongest exactly when recon starts producing interesting results.

For paper mode, extract the programme's asset list and classify each entry as in/out/unclear. The "unclear" pile is the exercise: those are the assets where a real tester either asks or stops, and choosing correctly under pressure is the skill being taught. Bug Bounty Overview.

### Pass 1 — Hosts and origins (~2 h)

*Paper mode for anything external; active only on loopback.*

The passive sources, in rough order of yield: certificate transparency logs, DNS aggregation services, the organisation's own published documentation and status pages, archived URL corpora, and code-hosting search. The ProjectDiscovery notes cover the tooling — subfinder for aggregation, httpx for probing what resolves, waybackurls and gau for archived URLs.

The interpretation matters more than the enumeration. For each host ask: is it production, staging or dead? Does it share a session cookie domain with the main application — because if it does, an XSS there is an XSS everywhere? Does it front the same origin or a different one? A staging host on a subdomain of the production cookie domain is a finding before you have tested anything on it.

Record for each: hostname, resolved address, HTTP status, title, technology hints, scope verdict, and the source that produced it.

### Pass 2 — Technology and version fingerprinting (~1.5 h)

```bash
curl -sSI http://127.0.0.1:3000/ | grep -iE 'server|x-powered-by|x-aspnet|via|set-cookie'
curl -sS  http://127.0.0.1:3000/ | grep -oE '<meta name="generator"[^>]*>'
```

Beyond headers: cookie names (`PHPSESSID`, `JSESSIONID`, `connect.sid`, `_session_id` each name a stack), error page shapes, default file paths, JavaScript framework globals, favicon hashes, and the structure of asset URLs.

Then map technology to attack surface. A Node/Express target makes prototype pollution and template injection worth prioritising; a PHP target makes file inclusion and deserialisation worth prioritising; a .NET target makes ViewState worth checking ([[Modern-Web-and-API-Attacks/ASP-NET-ViewState-Attacks|ASP.NET ViewState Attacks]]). This is the pass that makes later testing efficient rather than exhaustive.

Where you can identify versions, note them — but **do not assert a CVE you have not verified against the NVD record**. "Server reports nginx 1.24" is a fact; "therefore vulnerable to CVE-XXXX-YYYY" is a claim requiring evidence. Method in Common Vulnerabilities and Exposures (CVE).

This pass is actually two distinct questions, and the WSTG tracks them as separate test cases for a reason: *what is it built on* is a different investigation from *what is it, specifically*. Both matter, and they point at different next steps — the framework tells you which classes of bug to prioritise, the specific application and version tells you which published advisories to pull.

#### Case 1 — the framework (WSTG-INFO-08)

The question here is the stack, not the product: Django, Rails, Laravel, Express, ASP.NET. Signals, roughly in order of reliability: cookie names the framework sets by default (`laravel_session`, `connect.sid`, `CAKEPHP`, `django`) — an administrator who renames the session cookie is rare; response headers such as `X-Powered-By`, which are cheap to check but also cheap for the target to strip or spoof; default error pages and stack traces, which frequently name the framework outright; static-asset path conventions and template-engine artefacts left in HTML comments; and framework-specific globals exposed to client-side JavaScript.

```bash
whatweb http://127.0.0.1:3000/
nmap -sV --script=http-headers,http-generator 127.0.0.1 -p 3000,8081
```

`whatweb`'s default aggression level (`1`) sends a single request plus redirect-following and is enough for framework-level signals — save the more aggressive `-a 3` for the version-pinning pass below. The `http-headers` NSE script retrieves the raw response headers via a HEAD request; `http-generator` reads the `<meta name="generator">` tag specifically. Wappalyzer (browser extension) answers the same question visually and is worth cross-checking against, though its own documentation notes it can produce false positives — treat any single source as a lead, not a conclusion.

#### Case 2 — the specific application and version (WSTG-INFO-09)

The question here is not the stack but the product running on it — WordPress 6.4, Jira, Confluence, a named CMS or off-the-shelf application — and, where possible, its exact version. This is the pass that turns a framework guess into a published-CVE checklist: "Laravel" tells you which bug classes to expect; "WordPress 6.4.1 with plugin X 2.3.0" tells you which specific advisories to pull.

Signals: version-disclosing files (`CHANGELOG`, `readme.txt`, `RELEASE-NOTES.txt`); `generator` meta tags naming the product and often the version; directory and endpoint layouts that only that product ships (`/wp-content/plugins/`, `/wp-admin/`, `/administrator/` for Joomla); and favicon hashes, a strong signal precisely because default favicons are rarely replaced.

```bash
nmap --script=http-favicon 127.0.0.1 -p 3000,8081
whatweb -a 3 http://127.0.0.1:3000/
```

`http-favicon` fetches the site's favicon and matches its hash against a database of known applications, reporting the product name on a hit or the raw MD5 otherwise — useful even when every other signal has been stripped, because nobody remembers to change the icon. Raising `whatweb` to aggression `3` runs deeper checks than the default and is what the tool's own documentation cites for pinning an exact WordPress build rather than just naming the product. Once a CMS is confirmed, product-specific enumeration goes further still — nmap's `http-wordpress-enum` script inventories a confirmed WordPress install's themes and plugins with version data read from each plugin's `readme.txt`. It is *intrusive*-category, so run it only after the product is confirmed, not as a discovery step, and note that neither loopback target in this capstone is WordPress — treat that command as illustrative for a target where it applies.

Note: OWASP itself merged WSTG-INFO-09 into WSTG-INFO-08's page in the stable v4.2 guide (see References), retiring INFO-09 as an independent case — this note keeps Case 1 and Case 2 separate above because they answer different operational questions, not because the standard still does.

### Pass 3 — Routes and endpoints (~2.5 h)

Four sources, merged. Each finds what the others miss, which is why all four are needed.

**Spidering.** Drive the application through a proxy as every role, capture everything, and diff the roles.

```bash
mitmdump -p 8082 -w flows.mitm
mitmdump -nr flows.mitm -s /dev/stdin <<'PY'
def response(flow):
    print(flow.response.status_code, flow.request.method, flow.request.path.split('?')[0])
PY
```

**Client-side analysis.** The bundle contains every route the client *can* construct, including admin components your role never renders. This is consistently the highest-yield source on a modern application — [[Recon-and-Mapping/Analyzing-JavaScript-Files|Analyzing JavaScript Files]] and js-beautify.

```bash
curl -s http://127.0.0.1:3000/main.js | tr '"' '\n' | grep -E '^/(api|rest|admin)' | sort -u
```

**Content discovery.** For the routes nothing references.

```bash
ffuf -u http://127.0.0.1:3000/FUZZ -w /usr/share/wordlists/dirb/common.txt \
     -mc 200,201,204,301,302,307,401,403 -t 20 -o recon/routes/ffuf.json -of json
```

Do the extension sweep too (`.bak`, `.old`, `.zip`, `.sql`, `.log`, `.swp`, `~`), and check for the standard exposures: `/.git/HEAD`, `/.env`, `/.DS_Store`, `/server-status`, `/actuator`, `/swagger.json`. See [[Crypto-and-Configuration/Directory-Listing-and-Exposed-Files|Directory Listing and Exposed Files]] — a single accessible `/.git/` collapses the rest of the engagement into a source review.

**Documentation.** OpenAPI/Swagger, GraphQL introspection, `robots.txt`, `sitemap.xml`, `.well-known/`. When present, this beats all three other sources combined.

Record for each route: method(s), authentication required, role required, parameters observed, response type, and discovery source.

### Pass 4 — Parameters and inputs (~2 h)

Routes are only half the surface; a route with an undiscovered parameter is an undiscovered endpoint.

```bash
arjun -u http://127.0.0.1:8081/vulnerabilities/sqli/ -c 5 -t 10
```

Beyond automated mining, enumerate deliberately: parameters seen on *other* endpoints (applications reuse names), parameters named in the bundle, parameters in archived URLs, and — the systematically under-tested surface — **headers the application reads**: `X-Forwarded-For`, `X-Forwarded-Host`, `X-Original-URL`, `Referer`, `User-Agent`, `Accept-Language`, and any custom `X-` header the code touches. Also cookies that are not the session, and file-upload fields with their accepted types.

Remember the limitation demonstrated in [[Practical-Labs/Lab-Mass-Assignment-Privilege-Escalation|Lab: Mass Assignment Privilege Escalation]]: automated parameter discovery finds parameters that change a response. A parameter with a purely *stored* effect is invisible to it, and must be found by reading, by inference, or by probing a different endpoint for the side effect.

Background: [[Web-Application-Fundamentals/Identify-Application-Entry-Points|Identify Application Entry Points]] and [[Web-Application-Fundamentals/Parameter|Parameter]].

### Pass 5 — Identity, session and trust boundaries (~1.5 h)

The layer that turns a route list into an attack surface model.

- **Roles.** Every role the application supports, how one is assigned, and how the application knows which you have — a session lookup, a JWT claim, a cookie, a header.
- **Session mechanics.** Where the identifier lives, its attributes, its lifetime, whether it rotates on privilege change. [[Session-Management/Session-Management|Session Management]] and [[Session-Management/Cookie-Attributes|Cookie Attributes]].
- **Authentication routes.** Login, registration, reset, MFA, SSO, remember-me, API tokens. Each is a distinct surface.
- **Trust boundaries.** Which component believes another validated the input. Enumerate the hops: browser→CDN→proxy→app→worker→database, plus any webhook or callback.
- **Client-side storage.** What the application keeps in `localStorage` and `sessionStorage`, because anything there is readable by any script on the origin — [[Crypto-and-Configuration/HTML5-Storage-Risks|HTML5 Storage Risks]].

### Pass 6 — Prioritise, and hand over (~1 h)

An inventory that does not tell the next tester where to start is only half a deliverable. Score each surface item by:

- **Reachability** — anonymous, authenticated, privileged.
- **Interpreter contact** — does it reach a query, a shell, a template, a parser, a file path?
- **State change** — does it write?
- **Novelty** — is it undocumented, unlinked, or on a forgotten host? Unlinked and undocumented endpoints have a markedly higher defect rate, because nobody reviewed them.

The output is a ranked list of "test these first, for these reasons". That list is what makes the map worth the ten hours.

## Deliverables

1. **Asset inventory** — hosts and origins with provenance, evidence and a scope verdict for each.
2. **Technology profile** — components and versions with the evidence that established them, and the attack classes each implies. No unverified CVE claims.
3. **Route inventory** — every endpoint with method, auth requirement, role, and discovery source.
4. **Parameter inventory** — every input including headers and cookies, per endpoint.
5. **Identity and trust model** — roles, session mechanics, authentication routes, and a diagram of the component hops with the validating side marked.
6. **Prioritised testing plan** — the ranked surface list with the reason for each ranking, ready to hand to the tester who runs the next capstone.
7. **Scope decision log** — every asset classified "unclear", what you decided, and why. In real engagements this document is what protects you.

## Assessment Criteria

| Criterion | Developing | Competent | Strong |
| --- | --- | --- | --- |
| **Scope discipline** | Tested whatever was found. | Scope written down and followed. | Unclear assets logged with a decision and a rationale. |
| **Host coverage** | The main site. | Passive sources merged and deduplicated. | Cookie-domain and origin relationships assessed, not just hostnames listed. |
| **Route coverage** | Spidered the UI. | Four sources merged. | Documentation endpoints and role-diff routes included, provenance recorded. |
| **Parameter coverage** | Visible form fields. | Automated mining plus bundle mining. | Headers, cookies and stored-effect parameters covered, with the tool's limits stated. |
| **Trust modelling** | Not attempted. | Roles and session mechanics documented. | Component hops mapped with the validating side identified. |
| **Evidence** | Assertions. | Tool output retained. | Every row traceable to a request or a source, with a timestamp. |
| **Usefulness** | A list. | Organised inventory. | Ranked plan that demonstrably shortens the next engagement. |

## Extensions

- **Measure yourself.** Run this capstone, then run [[Mini-Projects/Full-Web-Application-Assessment|Full Web Application Assessment]] against the same target, and record how many findings landed on surface your map contained. That percentage is the only honest metric for recon quality, and it is humbling the first time.
- **Automate the diff.** Snapshot the map, wait a fortnight, re-run, and diff. New endpoints between snapshots are unreviewed endpoints, and continuous surface monitoring is a genuinely valuable service to offer a client.
- **Do the same organisation twice, six months apart.** Attack surface grows; watching it grow teaches more about real risk than any single assessment.
- **Feed the map into detection.** Hand the route inventory to [[Mini-Projects/Detection-Engineering-Project|Detection Engineering Project]] — a defender who knows every legitimate route can alert on requests to routes that should not exist, which is a rare and powerful rule.

## References

- [OWASP Web Security Testing Guide — Information Gathering](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP WSTG v4.2 — 4.1.8 Fingerprint Web Application Framework (WSTG-INFO-08)](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/08-Fingerprint_Web_Application_Framework) — in the live v4.2 guide this page also carries WSTG-INFO-09 (Fingerprint Web Application), which OWASP merged into it; this note still treats framework identification and specific-application/version identification as separate operational cases, above, because they drive different next steps.
- [WhatWeb](https://github.com/urbanadventurer/WhatWeb) · [Wappalyzer](https://www.wappalyzer.com/) · [Nmap NSE: http-headers](https://nmap.org/nsedoc/scripts/http-headers.html) · [http-generator](https://nmap.org/nsedoc/scripts/http-generator.html) · [http-favicon](https://nmap.org/nsedoc/scripts/http-favicon.html) · [http-wordpress-enum](https://nmap.org/nsedoc/scripts/http-wordpress-enum.html)
- [OWASP Amass project](https://owasp.org/www-project-amass/)
- [PTES — Intelligence Gathering](http://www.pentest-standard.org/index.php/Intelligence_Gathering)
- [NIST SP 800-115 — Technical Guide to Information Security Testing](https://csrc.nist.gov/pubs/sp/800/115/final)
- [ProjectDiscovery documentation](https://docs.projectdiscovery.io/) · [ffuf](https://github.com/ffuf/ffuf) · [arjun](https://github.com/s0md3v/Arjun) · [mitmproxy](https://docs.mitmproxy.org/)
- [NVD API — verifying a CVE before you cite it](https://services.nvd.nist.gov/rest/json/cves/2.0)

## Related

- [[Recon-and-Mapping/Readme|Recon and Mapping]] — the module supplying every technique in this project.
- Bug Bounty Program Scope — the reading that Pass 0 depends on.
- [[Recon-and-Mapping/Analyzing-JavaScript-Files|Analyzing JavaScript Files]] — the highest-yield source in Pass 3.
- [[Web-Application-Fundamentals/Identify-Application-Entry-Points|Identify Application Entry Points]] — the fundamentals behind Pass 4.
- [[Mini-Projects/Full-Web-Application-Assessment|Full Web Application Assessment]] — the engagement this map is built for.
- [[Mini-Projects/API-and-Web-Combined-Assessment|API and Web Combined Assessment]] — where the endpoint inventory technique is applied to a split architecture.
- [[Mini-Projects/Access-Control-Matrix-Project|Access Control Matrix Project]] — consumes the route and role inventories directly as its operation and principal axes.
- [[Mini-Projects/Injection-Hunt-Project|Injection Hunt Project]] — consumes the parameter inventory as its entry-point list.
- [[Mini-Projects/Detection-Engineering-Project|Detection Engineering Project]] — the defensive use of a complete route inventory.
- [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]] — how the map appears in the final deliverable.
- [[Mini-Projects/Readme|Mini Projects]] — capstone index and shared engagement guidance.

## Navigation

- **Home:** [[Readme|Course Home]]
