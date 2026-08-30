# API and Web Combined Assessment

A capstone that tests one product through both of its front doors — the rendered web application and the API it talks to — and reports the gap between them, because in a modern stack the vulnerability is almost never in either half alone.

> [!warning] Authorized use only
> Run this only against the disposable targets described below, on an isolated host, with every
> container bound to `127.0.0.1`. API testing is disproportionately destructive: object-level
> authorisation probes write to real records, and a mass-assignment sweep modifies data
> irreversibly. Everything here is lawful only against systems you own or are contracted in writing
> to test.

**Type:** Capstone · **Targets:** OWASP Juice Shop (Angular front end plus REST API) and one PHP open-source application · **Difficulty:** Advanced · **Time:** ~12–14 h · **OWASP:** A01:2021, A03:2021, A05:2021 · **OWASP API:** API1, API3, API5

## Overview

A decade ago "the application" and "the server" were the same thing: a form posted, PHP rendered HTML, and one team owned every line in between. Today the browser downloads a bundle that talks to an API, that API is also consumed by a mobile client and a partner integration, and the two halves are versioned, deployed and — crucially — **authorised** separately.

That separation is where the findings live. The web UI hides the "delete organisation" button from a viewer; the API endpoint behind it checks nothing. The web UI validates an email address with a regular expression; the API accepts anything. The web UI enforces a five-item basket limit in JavaScript; the API mints orders of any size. In each case neither team wrote a bug, exactly. The UI team assumed the API enforced the rule, and the API team assumed the UI did.

Testing the two halves separately reproduces that same mistake. This capstone therefore has one organising discipline: **every control you find in the UI must be re-tested directly against the API**, and every API capability you find must be checked for whether the UI ever exposes it.

### Threat model

Four attackers, each seeing a different subset of the surface.

| Attacker | What they see | What they can reach | Findings this produces |
| --- | --- | --- | --- |
| **Anonymous browser user** | The bundle, all its routes, every API path it references | Unauthenticated endpoints, plus anything with a missing auth check | Unauthenticated API exposure, information disclosure through the bundle |
| **Authenticated low-privilege user** | Their own UI, plus the whole API by inspection | Any endpoint, including ones their UI never calls | Broken function-level authorisation (API5), broken object-level authorisation (API1) |
| **Authenticated user with a scripted client** | No UI constraints at all | Every parameter, every verb, every field | Mass assignment (API3), rate-limit bypass, business-logic abuse |
| **Partner or mobile integration** | A different, often older, API version | Deprecated endpoints, `/v1` alongside `/v2` | Shadow and zombie APIs, weaker auth on legacy versions |

The third row is the one that produces most real findings, and it is the one a UI-driven test never reaches. Write it at the top of your notes.

### The two questions that structure the whole engagement

1. **For every rule the UI enforces — does the API enforce it too?**
2. **For every capability the API offers — does the UI ever expose it, and if not, is it protected on the assumption that nobody knows it exists?**

Everything in the methodology is a way of answering one of those two.

## Scope & Rules of Engagement

### Target selection

- **OWASP Juice Shop** — an Angular single-page front end over a REST API, which is the exact architecture this capstone is about. It is the primary target.
- **One PHP open-source application** from PHP Open Source Projects — a server-rendered application with an AJAX layer bolted on, which is the *other* common architecture and produces a different failure mode: endpoints that were never designed to be called directly.

> [!important] Verification boundary
> Neither target was exercised end to end while writing this note. Every request shape below is
> **illustrative** — it shows what to send and what to look for, not what your instance will return.
> Confirm everything against your own build, because Juice Shop's routes and challenge set change
> between releases, and record the version you tested in your report.

### Environment

```bash
# Check first; 3000 and 8080 are both commonly taken on a testing host.
ss -ltn | grep -E ':(3000|8081)\b' || echo 'both free'

docker run -d --name juiceshop -p 127.0.0.1:3000:3000 bkimminich/juice-shop
docker run -d --name dvwa      -p 127.0.0.1:8081:80   vulnerables/web-dvwa
```

Create **at least three** accounts before you start: two ordinary users at the same privilege level (for horizontal tests) and one with elevated rights if the target has roles. A two-account test cannot distinguish "the API checks ownership" from "the API checks authentication", and that distinction is the finding.

### Rules of engagement

| Item | Value for this capstone |
| --- | --- |
| In scope | HTTP(S) served by the loopback targets, their APIs at every version, their client bundles, their response headers. |
| Out of scope | The container runtime, the host OS, any third-party CDN or telemetry endpoint the bundle references. |
| Permitted | `curl`, `httpie`, `ffuf`, `arjun`, `mitmproxy`, `python3`, browser developer tools, a local attacker origin. |
| Prohibited | Any request to a host that is not on `127.0.0.1`. Automated scanners against anything but your own containers. Destructive proofs beyond one record you created yourself. |
| Data discipline | Create your own records to attack. Never delete or corrupt a record you did not create, even in a lab — it makes your own results unreproducible. |
| Time box | 12–14 hours across at least three sittings. |
| Reset point | `docker rm -f juiceshop dvwa` and recreate. Do a full reset between the object-authorisation pass and the business-logic pass. |

> [!note] Tooling
> Burp Suite is **not installed on the authoring host**. Its Repeater, Intruder and the *Autorize*
> extension are the conventional route for the authorisation matrix, and the vendor documentation is
> at [PortSwigger](https://portswigger.net/burp/documentation) — see also
> [[Access-Control-Testing/Autorize-Burp-Suite-extension|Autorize Burp Suite extension]].
> Every step below has a `curl`/`python3` equivalent, and `mitmproxy` covers the interception role.

## Methodology

Six passes. Pass 2 depends on Pass 1's inventory; everything after that can be reordered, but do not start testing before you have the inventory, because an incomplete endpoint list silently caps every later result.

### Pass 1 — Build the endpoint inventory from three independent sources (~2 h)

The inventory is the deliverable that determines the quality of the whole engagement. Build it three ways and merge, because each source misses different things.

**Source A — drive the UI through a proxy.** Exercise every feature, including error paths, and capture every request.

```bash
mitmdump -p 8082 -w flows.mitm   # then set the browser proxy to 127.0.0.1:8082
mitmdump -nr flows.mitm -s /dev/stdin <<'PY'
def response(flow):
    print(flow.request.method, flow.request.pretty_url.split('?')[0])
PY
```

This gives you the endpoints the UI *uses*. It is the smallest of the three sets.

**Source B — read the bundle.** Every route string the client can construct is in the JavaScript, including ones behind feature flags and admin-only components.

```bash
curl -s http://127.0.0.1:3000/main.js -o main.js
npx js-beautify main.js -o main.pretty.js 2>/dev/null || echo "use the browser Sources pretty-print"
grep -oE '"/(api|rest)/[a-zA-Z0-9_/-]+' main.pretty.js | sort -u
```

Technique in [[Recon-and-Mapping/Analyzing-JavaScript-Files|Analyzing JavaScript Files]]. This routinely finds endpoints the UI never calls in your role — which is the whole point.

**Source C — brute force the paths the other two missed.**

```bash
ffuf -u http://127.0.0.1:3000/api/FUZZ -w wordlist.txt -mc all -fc 404 \
     -H 'Authorization: Bearer <low-priv token>'
```

Also check for machine-readable documentation, which is the fastest possible win when it exists: `/swagger.json`, `/openapi.json`, `/api-docs`, `/graphql` (introspection), `/.well-known/`.

Record every endpoint as: method, path, parameters, auth required (yes/no/unknown), and **which source found it**. That last column matters — an endpoint found only by source B or C is one the UI never exposes, and those rows have the highest hit rate in Pass 3.

### Pass 2 — Test every UI-side control against the API (~2 h)

Walk the UI and write down every rule it appears to enforce: disabled buttons, hidden menu items, field length limits, dropdown option sets, client-side validation, quantity caps, read-only fields. Then, for each one, issue the request the UI would never send.

```http
PATCH /api/Users/17 HTTP/1.1
Host: 127.0.0.1:3000
Authorization: Bearer <low-privilege token>
Content-Type: application/json

{"email":"attacker@example.net","role":"admin","deluxeToken":"x"}
```

A `200` here where the UI shows no role selector is a finding, and it is the finding the UI-only tester never sees. Cover the systematic version in [[Business-Logic-and-Race-Conditions/Client-Enforced-Constraint-Bypass|Client-Enforced Constraint Bypass]], the field-injection version in [[Practical-Labs/Lab-Mass-Assignment-Privilege-Escalation|Lab: Mass Assignment Privilege Escalation]].

Also try each endpoint with **verbs the UI never uses** — `PUT`, `DELETE`, `PATCH`, `OPTIONS` — and with method override headers, per [[Access-Control-Testing/Method-based-access-control-can-be-circumvented|Method-based access control can be circumvented]] and [[Web-Application-Fundamentals/HTTP-Methods-API-Endpoint-vs-Server-Level|HTTP Methods: API Endpoint vs Server Level]].

### Pass 3 — Object- and function-level authorisation (~3 h)

The single highest-yield pass. Build a matrix: rows are endpoints, columns are actors (anonymous, user A, user B, admin), cells are the observed status code and whether the response contained another user's data.

```python
# Sketch: replay one request as every actor and diff.
for name, token in ACTORS.items():
    code, body = call("GET", "/api/Users/{}".format(USER_B_ID), token=token)
    print(name, code, "LEAK" if "userB@example" in body else "")
```

Test both dimensions explicitly, because they have different root causes:

- **Horizontal (API1 / IDOR)** — user A reaching user B's object. Vary the identifier. If identifiers are UUIDs, do not stop: check whether they leak in list endpoints, search results, or error messages first. Detail in [[Access-Control-Testing/Insecure-Direct-Object-References(IDOR)|Insecure Direct Object References (IDOR)]].
- **Vertical (API5)** — a low-privilege user reaching an admin function. This is where the source-B and source-C endpoints pay off.

Two traps worth naming. First, a `403` on the *listing* endpoint and a `200` on the *item* endpoint is common and is a full finding. Second, an endpoint that returns `200` with an empty body may still have performed the action — check the side effect, not the response, exactly as in the mass-assignment lab.

### Pass 4 — Injection and input handling across both halves (~2 h)

Take the parameter inventory from Pass 1 and probe systematically rather than exhaustively. Prioritise parameters that reach a query, a template, a file path, or a shell — the sink taxonomy in [[Secure-Code-Review/Node-JS-Sink-Taxonomy|Node.js Sink Taxonomy]] and its siblings tells you which those are.

The API-specific angles that a web-only test misses:

- **Content-type confusion.** Send JSON where the endpoint expects form data and vice versa; different parsers, different validators. See [[Client-Side-Attacks/Cross-Site-Request-Forgery(XSRF)/CSRF-in-JSON-and-CORS-Contexts|CSRF in JSON and CORS Contexts]].
- **Type juggling.** `{"id": "1"}` versus `{"id": 1}` versus `{"id": [1]}` versus `{"id": {"$ne": null}}` — the last of which is [[Injection/NoSQL-Injection-in-Web-Applications|NoSQL Injection in Web Applications]].
- **Nested objects** reaching a recursive merge — [[Practical-Labs/Lab-Prototype-Pollution-Server-Side|Lab: Prototype Pollution Server Side]].
- **Stored payloads that render in the *other* half.** A value the API accepts happily may execute when the UI renders it; a value the UI escapes may not be escaped by the mobile client. Test the round trip, not the request.

Use `arjun` to find parameters the inventory missed, and remember its limitation from the mass-assignment lab: it finds parameters that change a response, not parameters with a stored effect.

### Pass 5 — Transport, headers and version surface (~1.5 h)

Run this against **every** distinct host, port and API version you found, not just the main one. Legacy versions are where the weak configuration lives.

```bash
for base in /api /rest /api/v1 /api/v2; do
  echo "== $base"
  curl -sSI "http://127.0.0.1:3000$base/Users" | grep -iE \
    'strict-transport|content-security|x-content-type|cache-control|access-control|server|x-powered-by'
done
```

Check each against [[Crypto-and-Configuration/HTTP-Security-Response-Headers/Analyse-HTTP-Response-Security-Headers|Analyse HTTP Response Security Headers]]. The API-specific items that matter most:

- **CORS.** A reflected `Access-Control-Allow-Origin` with `Access-Control-Allow-Credentials: true` makes every authenticated endpoint readable cross-origin — see [[Client-Side-Attacks/Cross-Origin-Resource-Sharing-(CORS)|Cross-Origin Resource Sharing (CORS)]].
- **Caching of authenticated JSON** — [[Crypto-and-Configuration/HTTP-Security-Response-Headers/Cache-Control-for-Sensitive-Responses|Cache-Control for Sensitive Responses]].
- **Token handling** — where the token lives, whether it is verified properly, and what its claims are. Run the whole of [[Modern-Web-and-API-Attacks/JSON-Web-Tokens(JWT)/Readme|JSON Web Tokens (JWT)]] against it if the target uses JWTs.
- **Rate limiting**, per endpoint rather than globally — [[Crypto-and-Configuration/Rate-limiting|Rate limiting]].
- **Verbose errors** — stack traces and framework banners are usually far chattier on the API than on the rendered pages. [[Crypto-and-Configuration/Debug-and-Error-Leakage|Debug and Error Leakage]].

### Pass 6 — Chain, rate and write up (~2 h)

Rate nothing until this pass. The chains that recur in this architecture:

- **Bundle disclosure + missing function-level auth.** An admin route name from the JavaScript plus no server-side role check equals full administrative access, and neither half is a finding on its own.
- **IDOR on a list endpoint + a UUID identifier scheme.** "Identifiers are unguessable" collapses the moment a list endpoint enumerates them.
- **Mass assignment + a business rule enforced only in the UI.** Set the field the UI would not let you set, then use the feature normally.
- **Weak API rate limiting + a UI-side account lockout.** The lockout that protects the login form frequently does not protect the API's token endpoint.
- **Reflected CORS + a token in a JSON response.** Cross-origin read of a session token collapses every other control at once.

Then rate each finding by what the attacker gains, and order the remediation by root cause rather than by severity — three findings that share one missing authorisation filter are one fix.

## Deliverables

1. **Endpoint inventory** — every method/path with parameters, required authentication, and the discovery source. This is the artefact that proves coverage, and it is worth more to the client than any single finding.
2. **UI-versus-API control table** — each rule the UI enforces, whether the API enforces it, and the request that proves it either way.
3. **Authorisation matrix** — endpoints × actors, with observed status and leak indication for every cell, including the cells that were correctly denied.
4. **Findings report** — one section per finding using the template in [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]], each with a `curl` reproduction a developer can paste.
5. **Architecture note** — one page for the client's engineering lead describing *where* authorisation is enforced in their stack today and where it should be enforced, with the specific gap named.
6. **Version and shadow-API register** — every API version, deprecated route and undocumented endpoint found, with the auth posture of each.

## Assessment Criteria

| Criterion | Developing | Competent | Strong |
| --- | --- | --- | --- |
| **Inventory** | Endpoints the UI called. | UI, bundle and brute-force sources merged. | Documentation endpoints, versions and shadow routes included, with the source recorded per row. |
| **UI/API gap** | Tested the UI, then tested the API. | Every UI-enforced rule re-tested against the API. | The report frames findings as *which layer assumed the other was checking*. |
| **Authorisation** | Tried one identifier as one user. | Full matrix with at least two same-level accounts. | Horizontal and vertical separated, negative results recorded, identifier-leak paths traced. |
| **Injection** | Payload list fired at every parameter. | Parameters prioritised by sink. | Round-trip tested — stored via the API, rendered in the UI. |
| **Configuration** | Headers checked on the home page. | Checked per host, port and API version. | CORS, caching and token handling assessed with a stated verdict on each. |
| **Chaining** | Findings listed separately. | At least two chains identified. | Chains drive the severity ratings and the remediation order. |
| **Honesty** | Illustrative output presented as captured. | Unverified behaviour labelled. | Target version recorded, and the reader told exactly what to re-confirm. |

## Extensions

- **Add a third client.** Point a mobile app or a partner integration at the same API and re-run Pass 3. Different clients frequently authenticate differently, and the weakest one sets the security of the whole API.
- **Write the authorisation contract.** Produce the table the client is missing: for each endpoint, which principal may call it and which objects they may touch. Then write an automated test per row. This is the deliverable that stops the class recurring.
- **GraphQL variant.** If the target exposes GraphQL, redo Passes 1 and 3 through introspection and field-level authorisation, where the object/function distinction blurs and per-field checks are usually absent.
- **Version diff.** Stand up two releases of the target and diff their route tables. New endpoints between versions are where authorisation regressions live — the technique is [[Secure-Code-Review/Patch-Diffing|Patch Diffing]] applied to routes.

## References

- [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) — the API1/API3/API5 categories this capstone is organised around.
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP Authorization Testing Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Testing_Automation_Cheat_Sheet.html)
- [OWASP REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html)
- [OWASP Juice Shop project](https://owasp.org/www-project-juice-shop/) — target documentation; confirm behaviour against your own release.
- [MDN — CORS](https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS)
- [mitmproxy documentation](https://docs.mitmproxy.org/) · [ffuf](https://github.com/ffuf/ffuf) · [arjun](https://github.com/s0md3v/Arjun)

## Related

- [[Mini-Projects/Full-Web-Application-Assessment|Full Web Application Assessment]] — the general engagement this one specialises for a split front-end/API architecture.
- [[Mini-Projects/Access-Control-Matrix-Project|Access Control Matrix Project]] — the deep version of Pass 3, worked across every role and object.
- [[Mini-Projects/Recon-and-Attack-Surface-Mapping|Recon and Attack Surface Mapping]] — the deep version of Pass 1, and the right prerequisite if your inventory keeps coming out thin.
- [[Mini-Projects/Injection-Hunt-Project|Injection Hunt Project]] — the deep version of Pass 4.
- [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]] — the finding template used for every result here.
- [[Practical-Labs/Lab-Mass-Assignment-Privilege-Escalation|Lab: Mass Assignment Privilege Escalation]] — technique drill for the Pass 2 field-injection work.
- [[Practical-Labs/Lab-Juice-Shop-Broken-Access-Control|Lab: Juice Shop Broken Access Control]] — technique drill for Pass 3 on this exact target.
- [[Practical-Labs/Lab-JWT-Algorithm-Confusion|Lab: JWT Algorithm Confusion]] — technique drill for the token half of Pass 5.
- [[Modern-Web-and-API-Attacks/Readme|Modern Web and API Attacks]] — the module supplying most of this capstone's techniques.
- [[Access-Control-Testing/Readme|Access Control Testing]] — the module behind Pass 3.
- [[Mini-Projects/Readme|Mini Projects]] — capstone index and shared engagement guidance.

## Navigation

- **Home:** [[Readme|Course Home]]
