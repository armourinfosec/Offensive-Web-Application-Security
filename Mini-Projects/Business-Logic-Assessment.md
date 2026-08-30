# Business Logic Assessment

A capstone for the findings no scanner will ever produce: the ones where every request is well-formed, every input passes validation, every authorisation check succeeds, and the application still does something its owners would never have agreed to.

> [!warning] Authorized use only
> Run this only against the disposable targets described below, on an isolated host, bound to
> `127.0.0.1`. Business-logic testing is *transactional* by nature — you place orders, apply
> refunds, redeem coupons and trigger workflows — so it writes to real data by design and several
> of its results are financial. Lawful only against systems you own or are contracted in writing to
> test, and never against a live commerce system without an explicit, written transaction budget.

**Type:** Capstone · **Targets:** OWASP Juice Shop plus one workflow application (ELMS or similar) · **Difficulty:** Advanced · **Time:** ~12–16 h · **OWASP:** A04:2021

## Overview

Every other class in this course has a signature. SQL injection has a quote; XSS has an angle bracket; IDOR has an incremented identifier. Business-logic flaws have none, because the attacker sends exactly the requests the application was built to receive — just not in the order, the quantity, the combination or the sequence anybody imagined.

That has three consequences that shape this entire capstone:

- **Tools cannot find them.** There is no payload to fuzz and no anomaly to match. A scanner sees a successful transaction.
- **They require domain understanding.** You cannot recognise "this discount should not stack" without knowing what a discount is meant to do here. Reading the application as a *business* comes before testing it as a system.
- **They are frequently the most expensive findings in the report.** A logic flaw that mints store credit is a direct, quantifiable loss, and it typically survives every control the security team has bought.

The method that produces them is not payload-driven at all. It is: **model the rules the application believes it is enforcing, then ask, for each rule, where it is enforced and what happens if that enforcement point is bypassed, repeated, reordered or raced.**

### Threat model

Six ways a rule fails, and the question that finds each.

| Failure mode | The question | Course reference |
| --- | --- | --- |
| **Enforced in the wrong place** | Is this rule checked by the browser, or by the server? | [[Business-Logic-and-Race-Conditions/Client-Enforced-Constraint-Bypass|Client-Enforced Constraint Bypass]] |
| **Enforced at the wrong step** | Can I reach step 4 without completing step 3? | [[Business-Logic-and-Race-Conditions/Flow-Order-Bypass|Flow Order Bypass]] |
| **Assumes a value range** | What if this number is negative, zero, huge, fractional, or a different currency? | [[Business-Logic-and-Race-Conditions/Numeric-and-Currency-Abuse|Numeric and Currency Abuse]] |
| **Assumes one at a time** | What if two identical requests arrive simultaneously? | [[Business-Logic-and-Race-Conditions/Race-Conditions/Race-Conditions-and-TOCTOU|Race Conditions and TOCTOU]] |
| **Assumes a single actor** | Which component thinks the other one validated this? | [[Business-Logic-and-Race-Conditions/Trust-Boundary-Confusion|Trust Boundary Confusion]] |
| **Assumes rules do not interact** | What if I apply two valid things at once? | [[Business-Logic-and-Race-Conditions/Coupon-and-Discount-Stacking|Coupon and Discount Stacking]] |

Note that all six are *assumptions*, not mistakes. The developer's code is correct given its assumptions; the assumptions were never written down, and therefore never tested. Your job is to write them down.

## Scope & Rules of Engagement

### Target selection

You need an application with **money, quantities, state transitions or approvals** — a CRUD app with no workflow has no logic to break.

- **OWASP Juice Shop** — a basket, coupons, a wallet, a review system and a delivery flow. Enough moving parts for genuine interaction bugs.
- **A workflow application** — Employee Leaves Management System (ELMS) is ideal because it has a genuine approval chain, quotas and states, which is where the contextual failures live. You also hold its source, so every hypothesis can be settled against the code.

> [!important] Verification boundary
> Neither target was exercised end to end while writing this note. Everything here is
> **illustrative**: it describes the questions to ask and the shape of the answers, not what your
> instance will return. Juice Shop's challenge set and pricing logic change between releases —
> record your version, and confirm every behaviour yourself before it enters a report.

### Environment

```bash
ss -ltn | grep -E ':(3000|8082)\b' || echo 'free'
docker run -d --name juiceshop -p 127.0.0.1:3000:3000 bkimminich/juice-shop
```

Provision at least: two ordinary users, one approver or administrator, and — if the target supports it — one user in each unusual state (unverified, suspended, over quota). Record every starting balance, quota and stock level, because **every finding in this capstone is a difference between an expected and an actual number**, and you cannot compute one without the baseline.

### Rules of engagement

| Item | Value for this capstone |
| --- | --- |
| In scope | Every workflow, transaction, quota and state transition on the loopback targets. |
| Out of scope | Payment providers, email delivery, any external integration. Stub or observe them. |
| Permitted | `curl`, `httpie`, `python3` (including concurrent clients), `mitmproxy`, browser developer tools. |
| Prohibited | Anything that would constitute real financial gain on a real system. Concurrency testing against shared infrastructure. |
| Transaction discipline | Log every transaction you create with a timestamp and the expected effect. Business-logic testing generates a great deal of state, and unlogged state makes your results unreproducible. |
| Time box | 12–16 hours, with at least the first three on modelling before any testing. |
| Reset point | Full container recreation between passes. Race-condition testing in particular leaves inconsistent state that will fake later results. |

> [!note] Tooling
> Burp Suite is **not installed on the authoring host**, and its *Turbo Intruder* with the
> single-packet attack is the standard instrument for the concurrency pass — documented at
> [PortSwigger](https://portswigger.net/research/smashing-the-state-machine) and in
> [[Tooling/Burp-Suite/Burp-Turbo-Intruder|Burp Turbo Intruder]].
> The `python3` thread-pool approach in Pass 5 reproduces most of the effect; it will not achieve
> single-packet synchronisation, and where a race is too tight for it you should say so rather than
> report a negative result as proof of safety.

## Methodology

### Pass 1 — Learn the business before testing the system (~3 h)

This is the pass people skip, and skipping it is why most business-logic testing produces nothing.

Use the application as a real user. Complete every workflow end to end. Then write down, in plain English, the rules it appears to enforce. Aim for thirty or more; most will be uninteresting and the value is in the completeness.

Examples of the register you want:

```text
R1  A coupon may be applied once per order.
R2  An order total may not be negative.
R3  Store credit may not exceed the amount deposited.
R4  A leave request may not be approved by its own requester.
R5  Stock cannot go below zero.
R6  A review may only be left by a purchaser of that item.
R7  A refund may not exceed the amount paid.
R8  Quantity must be a positive integer.
R9  The delivery method's cost is added after discount, not before.
R10 A password reset link may be used once.
```

For each rule, record **where you believe it is enforced**: browser only, one server endpoint, several endpoints, or the database. That guess is the hypothesis each later pass tests. Where you hold the source, confirm it — `grep` for the constant, the comparison, the constraint — and the gap between where you *thought* it was enforced and where it actually is will itself suggest tests.

Background: [[Business-Logic-and-Race-Conditions/Business-Logic-Flaw-Taxonomy|Business Logic Flaw Taxonomy]] and [[Access-Control-Testing/Business-Logic-Vulnerabilities|Business Logic Vulnerabilities]].

### Pass 2 — Client-side enforcement (~1.5 h)

For every rule you marked "browser", send the request the browser refuses to send.

The systematic version: for each form, list every constraint expressed in HTML or JavaScript — `min`, `max`, `maxlength`, `pattern`, `disabled`, `readonly`, `<select>` option sets, and any validation function — then issue the request directly with a value outside it.

```http
POST /api/BasketItems HTTP/1.1
Host: 127.0.0.1:3000
Authorization: Bearer <token>
Content-Type: application/json

{"ProductId":1,"BasketId":"1","quantity":-5}
```

Pay particular attention to values the UI *computes* rather than accepts: prices, totals, tax, shipping cost, discount amounts, item identifiers in a dropdown. A field the user never types is a field nobody thought to validate. Detail in [[Business-Logic-and-Race-Conditions/Client-Enforced-Constraint-Bypass|Client-Enforced Constraint Bypass]].

### Pass 3 — Numeric and currency abuse (~2 h)

For every numeric field in the register, work a fixed ladder rather than improvising: zero, negative, a very large value, a fractional value where an integer is expected, a string where a number is expected, a numeric string with leading zeros or a `+`, scientific notation (`1e10`), and the type-boundary values for the target's language.

Then the arithmetic questions, which is where the money is:

- Does a negative quantity produce a **credit**?
- Does a large quantity **overflow** the total into a small or negative number?
- Does rounding favour the customer consistently? Repeated a thousand times, a half-penny is a finding.
- Can a currency be substituted so that 100 of a weak unit is charged as 100 of a strong one?
- Is the total **recomputed** server-side, or accepted from the client?

Method and the language-specific traps in [[Business-Logic-and-Race-Conditions/Numeric-and-Currency-Abuse|Numeric and Currency Abuse]].

### Pass 4 — Flow order and state machines (~2.5 h)

Draw the state machine for each workflow — states as nodes, requests as edges. Then attack the edges the diagram does not have.

For each workflow test: skipping a step, repeating a step, going backwards, performing a step after completion, performing two steps concurrently, and abandoning midway then resuming with modified data. The canonical commerce case is applying the discount after the total has been calculated but before payment is captured.

Then the approval questions, which are where workflow applications fail: can the requester approve their own request; can an approval be replayed; can a rejected item be resubmitted unchanged and approved by a different path; does a state change re-check entitlement or trust the earlier check?

[[Business-Logic-and-Race-Conditions/Flow-Order-Bypass|Flow Order Bypass]] and [[Access-Control-Testing/Multi-step-process-with-no-access-control-on-one-step|Multi-step process with no access control on one step]].

### Pass 5 — Concurrency (~2 h)

Every "once only" rule in the register is a concurrency test. A check followed by an action is a race unless the two are atomic, and most are not.

```python
#!/usr/bin/env python3
"""Fire N identical requests as simultaneously as a thread pool allows."""
import concurrent.futures, urllib.request, json

def send(_):
    req = urllib.request.Request("http://127.0.0.1:3000/api/redeem", method="POST",
                                 data=json.dumps({"code": "SAVE20"}).encode())
    req.add_header("Content-Type", "application/json")
    req.add_header("Authorization", "Bearer TOKEN")
    try:
        with urllib.request.urlopen(req) as r: return r.status
    except Exception as e: return getattr(e, "code", "ERR")

with concurrent.futures.ThreadPoolExecutor(max_workers=30) as ex:
    print(sorted(ex.map(send, range(30))))
```

Then **check the resulting state**, not the response codes — thirty `200`s with one redemption recorded is correct behaviour; five `200`s with five redemptions is the finding.

Targets: coupon redemption, gift-card use, withdrawal against a balance, stock decrement, one-time links, rate-limited actions, and vote or rating counters. Technique in [[Business-Logic-and-Race-Conditions/Race-Conditions/Limit-Overrun-Races|Limit Overrun Races]], with the precision method in [[Business-Logic-and-Race-Conditions/Race-Conditions/Single-Packet-Attack|Single-Packet Attack]], and the guided drill in [[Practical-Labs/Lab-Race-Condition-Limit-Overrun|Lab: Race Condition Limit Overrun]].

Be honest about negatives here. A thread pool that fails to trigger a race proves the race is narrow, not that it is absent.

### Pass 6 — Interaction and trust boundaries (~2 h)

The subtlest pass, and the source of the findings clients find most surprising.

**Rule interaction.** Take every pair of independently valid actions and ask what happens if both apply: two coupons, a discount plus a loyalty rate, a refund on a discounted item (refunded at full price?), a price change between adding to basket and checkout, a currency change mid-transaction. [[Business-Logic-and-Race-Conditions/Coupon-and-Discount-Stacking|Coupon and Discount Stacking]].

**Trust boundaries.** Every place two components exchange data is a place each may assume the other validated it. Map them: browser→API, API→worker, service→service, webhook→application, admin tool→database. Then ask which side actually validates. [[Business-Logic-and-Race-Conditions/Trust-Boundary-Confusion|Trust Boundary Confusion]].

**Bulk operations.** Endpoints that act on many objects at once frequently authorise the request but not each object in it. [[Business-Logic-and-Race-Conditions/Mass-Action-Abuse|Mass Action Abuse]].

### Pass 7 — Quantify, then write up (~1.5 h)

Business-logic findings must be reported in the client's own units, because that is what makes them undeniable and unignorable.

For each finding, state: the rule that was violated (quote it from your register), the sequence that violated it, the observed state afterwards versus the expected state, and the **quantified impact** — "an attacker can obtain unlimited store credit at a rate of one £20 coupon per second, limited only by request throughput" is a sentence that gets fixed this week.

Then name the root cause in enforcement terms: *this rule is enforced in the controller rather than in the database constraint, so any code path that writes directly bypasses it.*

## Deliverables

1. **Rule register** — the plain-English rules, where each is believed to be enforced, and where it actually is where you could confirm it. This is the primary artefact and the one the client has never had.
2. **State diagrams** — one per workflow, with the transitions you tested marked, including the ones that correctly failed.
3. **Test log** — every sequence attempted with expected and observed state. Negative results included; coverage is the deliverable.
4. **Findings report** — using [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]], each finding quoting the violated rule and quantifying the impact.
5. **Impact model** — for the financial findings, the rate and the ceiling: what an attacker gains per attempt and how many attempts are possible.
6. **Enforcement recommendations** — for each broken rule, where the check should live (database constraint, transaction boundary, state machine, idempotency key) rather than a patch to one endpoint.

## Assessment Criteria

| Criterion | Developing | Competent | Strong |
| --- | --- | --- | --- |
| **Domain modelling** | Started testing immediately. | Rules written down before testing. | Thirty-plus rules, each with an enforcement hypothesis, confirmed against source where available. |
| **Coverage** | Tested the checkout. | Every workflow's happy path and error paths. | Every rule tested against all six failure modes. |
| **Numeric work** | Tried a negative number. | The full ladder applied to every numeric field. | Rounding, currency and overflow examined, with the arithmetic shown. |
| **Concurrency** | Not tested. | Parallel requests fired at once-only actions. | Resulting *state* verified; timing limits of the harness stated honestly. |
| **Interaction** | Findings tested in isolation. | Pairs of valid actions combined. | Trust boundaries mapped and each side's validation determined. |
| **Quantification** | "An attacker could get a discount." | Impact described. | Rate and ceiling computed in the client's units. |
| **Root cause** | Per-endpoint fixes proposed. | Common cause noted. | Enforcement layer named — constraint, transaction, state machine. |

## Extensions

- **Write the invariants as tests.** Every rule in the register becomes an assertion the client can run in CI. This is the single most valuable thing you can hand over, because logic flaws regress silently and no scanner will catch the regression.
- **Attack the reporting layer.** If the application produces financial or compliance reports, test whether your logic abuse is visible in them. A flaw that also corrupts the client's own accounting is a materially more serious finding.
- **Add a second actor.** Many logic flaws need two colluding accounts — referral abuse, self-approval through a proxy, transfer loops between accounts. Re-run Pass 6 with two users acting in concert.
- **Race the authorisation checks.** Combine this capstone with [[Mini-Projects/Access-Control-Matrix-Project|Access Control Matrix Project]]: some correctly-implemented permission checks are bypassable under concurrency, which is a finding neither project produces alone.

## References

- [OWASP Top 10 2021 — A04: Insecure Design](https://owasp.org/Top10/A04_2021-Insecure_Design/)
- [OWASP Web Security Testing Guide — Business Logic Testing](https://owasp.org/www-project-web-security-testing-guide/)
- [PortSwigger — Business logic vulnerabilities](https://portswigger.net/web-security/logic-flaws)
- [PortSwigger Research — Smashing the state machine: the true potential of web race conditions](https://portswigger.net/research/smashing-the-state-machine)
- [CWE-840: Business Logic Errors](https://cwe.mitre.org/data/definitions/840.html) · [CWE-367: TOCTOU](https://cwe.mitre.org/data/definitions/367.html) · [CWE-190: Integer Overflow or Wraparound](https://cwe.mitre.org/data/definitions/190.html)
- [OWASP Juice Shop project](https://owasp.org/www-project-juice-shop/) — target documentation; confirm behaviour against your own release.

## Related

- [[Business-Logic-and-Race-Conditions/Readme|Business Logic and Race Conditions]] — the module supplying every technique in this project.
- [[Business-Logic-and-Race-Conditions/Business-Logic-Flaw-Taxonomy|Business Logic Flaw Taxonomy]] — the classification behind the threat-model table.
- [[Business-Logic-and-Race-Conditions/Race-Conditions/Readme|Race Conditions]] — the concurrency half, in depth.
- [[Practical-Labs/Lab-Race-Condition-Limit-Overrun|Lab: Race Condition Limit Overrun]] — the guided drill for Pass 5.
- [[Practical-Labs/Lab-Mass-Assignment-Privilege-Escalation|Lab: Mass Assignment Privilege Escalation]] — the drill for the "field the UI never lets you set" half of Pass 2.
- [[Mini-Projects/Access-Control-Matrix-Project|Access Control Matrix Project]] — the contextual dimension there is this capstone's Pass 4, taken further.
- [[Mini-Projects/Full-Web-Application-Assessment|Full Web Application Assessment]] — the general engagement whose logic phase this capstone replaces.
- [[Mini-Projects/Detection-Engineering-Project|Detection Engineering Project]] — building the anomaly detections that catch logic abuse, since signatures cannot.
- [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]] — the finding template used here.
- [[Mini-Projects/Readme|Mini Projects]] — capstone index and shared engagement guidance.

## Navigation

- **Home:** [[Readme|Course Home]]
