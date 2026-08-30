# Access Control Matrix Project

A capstone that builds the artefact most applications have never possessed — a complete grid of every principal against every operation and every object — and then tests every cell in it, because broken access control is a coverage problem long before it is a technique problem.

> [!warning] Authorized use only
> Run this only against the disposable targets described below, on an isolated host, with every
> container bound to `127.0.0.1`. Access-control testing is inherently a series of unauthorised
> actions: you are deliberately attempting operations you are not entitled to perform, and several
> of them write or delete. That is lawful only against systems you own or are contracted in writing
> to test.

**Type:** Capstone · **Targets:** DVWA plus one multi-role application (Juice Shop or a PHP open-source project) · **Difficulty:** Advanced · **Time:** ~12–15 h · **OWASP:** A01:2021

## Overview

Broken access control has sat at the top of the OWASP Top 10 since the 2021 edition, and the reason is not that the techniques are hard. `GET /api/orders/1338` instead of `1337` is not a technique. It is that access control is the only vulnerability class where **the number of things to check is the product of three sets** — principals × operations × objects — and nobody ever writes that product down.

A tester who probes "a few IDORs" is sampling a space of several thousand cells and reporting what the sample happened to contain. A tester who builds the matrix first can say something far more valuable: *here is the complete set, here are the cells that fail, and here is the pattern in which cells fail.* That pattern is the finding. Nine IDORs on nine endpoints is one finding — "ownership is checked in the controller rather than in the data layer, so any endpoint that queries directly is unprotected" — plus nine pieces of evidence.

This capstone is therefore about method rather than payloads, and its main deliverable is a document, not an exploit.

### Threat model

Access control fails in four distinguishable ways. Every cell you test fails in one of them, and the fix is different for each — which is why the matrix records the *kind* of failure and not just a red square.

| Failure | Question it answers | Typical root cause | Example |
| --- | --- | --- | --- |
| **Vertical** | Can a lower privilege perform a higher-privilege operation? | The check lives in the UI, or in a middleware that does not cover every route | A customer calling `POST /admin/users` |
| **Horizontal** | Can a principal reach another principal's object at the same privilege? | Authentication checked, ownership not | User A reading user B's invoice |
| **Contextual / state** | Can an operation be performed at a point in the workflow where it should be forbidden? | State machine enforced by page order, not by the server | Approving your own expense claim; skipping a payment step |
| **Multi-tenant** | Can a principal reach another tenant's data? | Tenant identifier taken from the request rather than from the session | `?org_id=` accepted from the client |

Two rules follow, and both are worth writing on the first page of your notes:

- **Authentication is not authorisation.** A `401` proves the endpoint checks identity. It says nothing about whether it checks entitlement, and a great many endpoints check the first and not the second.
- **Absence of a link is not a control.** "That URL is not in the menu for that role" is the single most common explanation offered for an unprotected admin function, and it is not a control — see [[Access-Control-Testing/Unprotected-Admin-Functionality-with-Unpredictable-URL|Unprotected Admin Functionality with Unpredictable URL]].

## Scope & Rules of Engagement

### Target selection

You need a target with **at least three roles and at least two users per role**. Two users at the same level is the non-negotiable minimum: with only one account per role you cannot distinguish "checks ownership" from "checks authentication", and that distinction is most of this capstone.

- **DVWA** — for calibration. It is small enough that a complete matrix is achievable in an hour, which is the right way to learn the method before applying it to something large.
- **A multi-role application** — Juice Shop (customer/admin) or a PHP open-source project such as Employee Leaves Management System (ELMS), which has genuine role separation and an approval workflow — exactly the contextual dimension the simpler targets lack.

> [!important] Verification boundary
> The application behaviours described below are **illustrative**. They describe what to test and
> how to interpret the result, not what your instance will return. Confirm every response against
> your own build, and record the target version in the report.

### Environment

```bash
ss -ltn | grep -E ':(3000|8081)\b' || echo 'both free'
docker run -d --name dvwa      -p 127.0.0.1:8081:80   vulnerables/web-dvwa
docker run -d --name juiceshop -p 127.0.0.1:3000:3000 bkimminich/juice-shop
```

Then provision, and **write down every credential and every object identifier as you create it** — the matrix is unusable without a stable object inventory:

| Principal | Role | Owns |
| --- | --- | --- |
| `anon` | — | nothing |
| `alice` | user | order #A, document #A |
| `bob` | user | order #B, document #B |
| `mallory` | user (locked/suspended, if supported) | order #M |
| `admin` | administrator | — |

### Rules of engagement

| Item | Value for this capstone |
| --- | --- |
| In scope | Every route, verb and object identifier on the loopback targets. |
| Out of scope | The container runtime, the host, anything not on `127.0.0.1`. |
| Permitted | `curl`, `httpie`, `ffuf`, `mitmproxy`, `python3`, browser developer tools. |
| Prohibited | Destructive operations against objects you did not create. Use `alice`'s own order as the delete target, never a fixture you need later. |
| Session discipline | One cookie jar per principal, named for the principal. Cross-contaminated sessions are the number-one cause of false results in this work. |
| Time box | 12–15 hours. Budget a third of it for building the matrix before any testing. |
| Reset point | Recreate the containers and re-provision between the read pass and the write pass, so a successful write does not contaminate later reads. |

> [!note] Tooling
> Burp Suite is **not installed on the authoring host**. The *Autorize* extension automates exactly
> this matrix by replaying every proxied request as a second principal, and it is the professional
> answer where it is available — see
> [[Access-Control-Testing/Autorize-Burp-Suite-extension|Autorize Burp Suite extension]]
> and [PortSwigger's documentation](https://portswigger.net/burp/documentation). The `python3`
> replayer in Pass 3 below does the same job with the tools present here.

## Methodology

### Pass 1 — Enumerate the three axes (~3 h)

Nothing else works if this is incomplete, so do it properly and do it first.

**Principals.** Every role, plus the states that behave like roles: anonymous, authenticated-but-unverified, suspended, expired-session, password-reset-in-progress, and — often forgotten — *a user who was previously an admin*. Role changes that do not invalidate existing sessions are their own finding; see [[Session-Management/Concurrent-Session-Handling|Concurrent Session Handling]].

**Operations.** Every method/path pair. Build the list from three independent sources exactly as in [[Mini-Projects/API-and-Web-Combined-Assessment|API and Web Combined Assessment]]: proxy the UI as each role, read the client bundle, and brute-force the gaps.

```bash
# Log in as each role in turn and capture what its UI actually calls.
mitmdump -p 8082 -w flows-admin.mitm
mitmdump -nr flows-admin.mitm -s /dev/stdin <<'PY'
def response(flow):
    print(flow.request.method, flow.request.path.split('?')[0])
PY
```

The **difference** between the admin capture and the user capture is your list of candidate vertical-escalation targets, and it is the highest-value list in the whole project.

**Objects.** Every identifier type — user, order, document, comment, tenant — with at least two instances owned by different principals. Note the identifier *scheme* per type (sequential, UUID, hashed, composite), because it determines how you enumerate but not whether the cell is vulnerable.

### Pass 2 — Predict before you test (~1 h)

Write the expected result in every cell *before* running anything: `allow` or `deny`. This is not busywork. It does three things:

- It forces you to derive the intended policy, which is frequently undocumented — and "the client could not tell me who is supposed to be able to do this" is itself a reportable finding.
- It converts each test into a **pass/fail against a stated expectation** rather than a judgement call afterwards, which is what makes the results defensible.
- It exposes cells nobody has ever thought about. Those are where the bugs are.

Cells you cannot predict get marked `?` and become questions for the client rather than assumptions in your report.

### Pass 3 — Automate the replay (~2 h)

Manual testing does not scale past a few dozen cells, and the matrix will have hundreds. Capture each request once, then replay it as every principal.

```python
#!/usr/bin/env python3
"""Replay one captured request as every principal and record the outcome."""
import json, urllib.request, urllib.error

BASE = "http://127.0.0.1:3000"
ACTORS = {"anon": None, "alice": "TOKEN_A", "bob": "TOKEN_B", "admin": "TOKEN_ADMIN"}
MARKERS = {"alice": "alice@example.net", "bob": "bob@example.net"}

def call(method, path, token=None, body=None):
    req = urllib.request.Request(BASE + path, method=method)
    if token: req.add_header("Authorization", "Bearer " + token)
    data = None
    if body is not None:
        data = json.dumps(body).encode(); req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, data) as r: return r.status, r.read().decode("utf8", "replace")
    except urllib.error.HTTPError as e: return e.code, e.read().decode("utf8", "replace")

def row(method, path, expected):
    out = []
    for name, tok in ACTORS.items():
        code, body = call(method, path, tok)
        leaked = [o for o, m in MARKERS.items() if m in body and o != name]
        out.append("%s=%s%s" % (name, code, "/LEAK:" + ",".join(leaked) if leaked else ""))
    print("%-6s %-32s expect=%-12s %s" % (method, path, expected, "  ".join(out)))

row("GET", "/api/Users/2",       "alice-only")
row("GET", "/api/admin/reports", "admin-only")
```

Two design points that matter more than the code. First, **check the body, not only the status** — a `200` returning an empty list is a correct deny; a `200` containing bob's email address when alice asked is a leak, and status-only tooling reports both as the same thing. Second, for write operations, **check the side effect afterwards**, because an endpoint can return `403` and still have performed the action, and can return `200` having done nothing.

### Pass 4 — Work the horizontal dimension properly (~2.5 h)

For each object type, in order:

1. **Direct substitution.** Swap the identifier. The base case — [[Access-Control-Testing/Insecure-Direct-Object-References(IDOR)|IDOR]].
2. **Parameter location.** The same identifier in the path, the query string, a JSON body, a header, and a cookie. Applications frequently check one location and read another; [[Access-Control-Testing/User-ID-controlled-by-request-parameter|User ID controlled by request parameter]] is the canonical case.
3. **Unpredictable identifiers.** Do not stop at "they are UUIDs". Look for where they leak: list endpoints, search, exports, notification emails, error messages, `Location` headers on redirects. [[Access-Control-Testing/User-ID-controlled-by-request-parameter-with-unpredictable-user-IDs|the unpredictable-ID variant]] exists precisely because the leak is usually one endpoint away.
4. **Second-order access.** An identifier you cannot use directly may be accepted by an export, a report, a webhook or a bulk endpoint — see [[Business-Logic-and-Race-Conditions/Mass-Action-Abuse|Mass Action Abuse]].
5. **Redirect and error leakage.** A `302` to a page you cannot load may still carry the data in its query string; a `404` versus `403` distinction enumerates which objects exist. [[Access-Control-Testing/User-ID-Controlled-by-Request-Parameter-with-Data-Leakage-in-Redirect|the redirect-leakage variant]].

### Pass 5 — Vertical and contextual (~2.5 h)

**Vertical.** Take the admin-only operation list from Pass 1 and call each one as every lower principal. Then attack the *mechanism* rather than the route:

- Role in a client-controlled place — a request parameter, a JSON field, a JWT claim, a cookie. [[Access-Control-Testing/User-role-controlled-by-request-parameter|User role controlled by request parameter]] and [[Practical-Labs/Lab-Mass-Assignment-Privilege-Escalation|Lab: Mass Assignment Privilege Escalation]].
- Checks that depend on a header the client sets — [[Access-Control-Testing/Referer-based-access-control|Referer-based access control]].
- Checks bound to a URL prefix that path normalisation defeats — [[Access-Control-Testing/URL-based-access-control-can-be-circumvented|URL-based access control can be circumvented]].
- Checks bound to a verb — [[Access-Control-Testing/Method-based-access-control-can-be-circumvented|Method-based access control can be circumvented]].

**Contextual.** The dimension a two-axis matrix misses entirely, and the one that produces the most interesting findings. For every multi-step workflow, test each step out of order, twice, and skipped:

- Submit step 3 without ever completing step 2 — [[Access-Control-Testing/Multi-step-process-with-no-access-control-on-one-step|Multi-step process with no access control on one step]] and [[Business-Logic-and-Race-Conditions/Flow-Order-Bypass|Flow Order Bypass]].
- Perform an approval as the requester.
- Replay a step after the workflow has completed.
- Act on an object after it has moved to a state that should freeze it.

### Pass 6 — Find the pattern, then rate (~1.5 h)

Sort the failing cells and look for the shape, because the shape is the finding:

- All failures on one **controller** → a missing middleware registration.
- All failures on one **verb** → the filter is method-scoped.
- All failures on **write** operations while reads are fine (or vice versa) → the check is in one code path only.
- All failures on **newer** endpoints → the pattern was not carried forward, and the next endpoint will fail too.
- Failures only where the object is reached **indirectly** (through a report, an export, a nested resource) → ownership is checked in the controller instead of in the data layer.

That last one is the classic, and its remediation sentence is worth memorising: *authorisation belongs in the query, not in the handler.* A data layer that cannot return another tenant's row makes the entire class structurally impossible.

Rate each finding by what the attacker gains from the *class*, not the single cell you happened to prove.

## Deliverables

1. **The matrix itself** — principals × operations × objects, every cell carrying: expected, observed, verdict, and evidence reference. This is the primary deliverable, and its completeness is what distinguishes this from a bug list.
2. **Failure-mode summary** — each failing cell classified vertical / horizontal / contextual / multi-tenant, with counts.
3. **Root-cause analysis** — the pattern behind the failures, stated as a sentence about where authorisation is enforced in this codebase and where it should be.
4. **Findings report** — grouped by root cause rather than by endpoint, using [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]].
5. **The replay harness** — your script, handed over, so the client can re-run the matrix after every release. This is the highest-value thing you can leave behind.
6. **Policy questions** — the `?` cells, written up as questions the client must answer, because an undocumented intended policy is a finding in its own right.

## Assessment Criteria

| Criterion | Developing | Competent | Strong |
| --- | --- | --- | --- |
| **Enumeration** | Endpoints the UI showed you. | Three sources merged; every role's UI proxied. | Role-difference list derived, and state-based principals included. |
| **Matrix completeness** | A handful of spot checks. | Every operation × every principal. | The object axis included, with two owners per object type. |
| **Prediction** | Results judged after the fact. | Expected value written before testing. | Unpredictable cells raised as policy questions. |
| **Horizontal depth** | Identifier substitution only. | Parameter location and identifier leakage checked. | Second-order paths — exports, reports, bulk endpoints — covered. |
| **Contextual** | Not tested. | Workflow steps tested out of order. | Replay, self-approval and post-completion actions covered. |
| **Root cause** | Findings listed per endpoint. | Common cause noted. | One sentence naming where authorisation lives and why the pattern fails. |
| **Reusability** | Manual notes. | A script that reproduces the results. | A harness the client can run in CI, with the expected matrix as its fixture. |

## Extensions

- **Turn the matrix into a test suite.** Every cell becomes an automated assertion. Hand it over and the class stops recurring — which is a better outcome than any single finding in the report.
- **Add the temporal axis.** Re-run the matrix after logout, after a password change, after a role downgrade and after session expiry. Sessions that survive a privilege revocation are a distinct and frequently severe finding — [[Session-Management/Logout-and-Session-Timeout-Testing|Logout and Session Timeout Testing]].
- **Multi-tenant depth.** If the target has organisations, add a tenant axis and test whether tenant identity is derived from the session or accepted from the request. This is usually the most severe finding available in a SaaS product.
- **Race the checks.** Some authorisation decisions are correct and still bypassable under concurrency — combine this matrix with [[Practical-Labs/Lab-Race-Condition-Limit-Overrun|Lab: Race Condition Limit Overrun]].

## References

- [OWASP Top 10 2021 — A01: Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [OWASP Insecure Direct Object Reference Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)
- [OWASP Web Security Testing Guide — Authorization Testing](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP API Security Top 10 — API1 and API5](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)
- [CWE-284: Improper Access Control](https://cwe.mitre.org/data/definitions/284.html) · [CWE-639: Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
- [NIST SP 800-162 — Attribute Based Access Control](https://csrc.nist.gov/pubs/sp/800/162/upd2/final)

## Related

- [[Access-Control-Testing/Readme|Access Control Testing]] — the module supplying every technique in this project.
- [[Access-Control-Testing/Access-Control-Vulnerabilities-in-Web-Applications|Access Control Vulnerabilities in Web Applications]] — the taxonomy behind the failure-mode column.
- [[Access-Control-Testing/Insecure-Direct-Object-References(IDOR)|Insecure Direct Object References (IDOR)]] — the base case of the horizontal dimension.
- [[Mini-Projects/API-and-Web-Combined-Assessment|API and Web Combined Assessment]] — where the operation axis comes from when the target has an API.
- [[Mini-Projects/Business-Logic-Assessment|Business Logic Assessment]] — the contextual dimension, taken much further.
- [[Mini-Projects/Remediation-Verification-Project|Remediation Verification Project]] — re-running this matrix after the fixes ship.
- [[Practical-Labs/Lab-Juice-Shop-Broken-Access-Control|Lab: Juice Shop Broken Access Control]] — technique drill before starting.
- [[Practical-Labs/Lab-Mass-Assignment-Privilege-Escalation|Lab: Mass Assignment Privilege Escalation]] — technique drill for the vertical mechanism attacks.
- [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]] — the finding template used here.
- [[Mini-Projects/Readme|Mini Projects]] — capstone index and shared engagement guidance.

## Navigation

- **Home:** [[Readme|Course Home]]
