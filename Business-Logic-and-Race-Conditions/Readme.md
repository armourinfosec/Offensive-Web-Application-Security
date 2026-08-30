# Business Logic & Race Conditions

This module covers flaws that appear when an application's rules are individually implemented correctly but can be defeated by using the workflow in an unintended order, at an unintended scale, or at an unintended moment in time.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

## Overview

Business-logic vulnerabilities are the part of web testing that a scanner cannot reach. There is no malformed payload and no injected metacharacter — every request is well-formed and every field holds a legal value. The bug is in the *assumptions*: that a user completes step two only after step one, that a price sent by the client matches the catalogue, that a coupon is redeemed once, that a discount is never negative. An attacker who understands the business better than the developer did simply exercises the workflow in a way nobody modelled.

The module's method note is [[Business-Logic-Flaw-Taxonomy]], which turns "look for weird stuff" into five recurring families of broken assumption — trust-boundary errors, flow-order assumptions, numeric and currency handling, state-machine gaps, and constraints left to the client — each with its own probe, its own tell, and its own fix. It also supplies the working process: model the domain, build a ledger of every rule the application claims to enforce, map each rule to the entry points that touch it, then negate them one at a time.

**Race conditions** are the timing-flavoured subset of the same problem, and they are the sharpest tool in this module. Where a classic logic flaw asks "what if I skip a step?", a race asks "what if I do this step fifty times at once?" The canonical shape is **TOCTOU** — Time-Of-Check to Time-Of-Use — where an application reads a condition (balance, attempt counter, coupon status) and acts on it later, leaving a window in which many concurrent requests all observe the same stale state and all pass the check. Coupon stacking, double-spend, OTP attempt-limit bypass, invite and vote limits, and file-upload validation swaps all reduce to that one pattern.

What changed recently is exploitability. Network jitter used to spread "parallel" requests over several milliseconds — wider than most race windows — so races were theoretically real and practically hard. The **single-packet attack** removed client-side jitter by packing many complete HTTP/2 requests into a single TCP packet (with last-byte synchronisation as the HTTP/1.1 fallback), which puts requests on the server within roughly a millisecond of each other. Races that were previously unreachable are now routine findings, which is exactly why this module exists as its own unit rather than a footnote.

The [[Business-Logic-and-Race-Conditions/Race-Conditions/Readme|Race Conditions]] subfolder carries that material in three notes: the TOCTOU model and target inventory, the limit-overrun shape that accounts for most exploitable web races, and the single-packet delivery technique itself. Note that the introductory [[Business-Logic-Vulnerabilities]] overview still lives under Access Control Testing and is slated to move here. Before starting, you should be comfortable with an intercepting proxy, session handling, and enough of the target's domain to know what "abnormal" would even look like.

## Learning Objectives

By the end of this module you will be able to:

- Describe the difference between a technical vulnerability and a business-logic flaw, and explain why automated scanning misses the latter.
- Classify a suspected logic flaw into one of five families and reach for that family's probe rather than improvising.
- Map an application's intended workflow, build a rule ledger from it, and systematically enumerate the assumptions each step depends on.
- Recognise the numeric failure modes — negative quantities, integer boundaries, floating-point currency, rounding — and test for them deliberately.
- Identify TOCTOU windows by locating single-use or limited actions such as redeem, withdraw, confirm, claim, vote and verify.
- Predict, probe and prove a limit overrun: build the inventory, baseline the latency, check for session locks and idempotency layers, then reduce the burst to the minimum that still works.
- Explain the single-packet attack and last-byte synchronisation, and choose the right one for an HTTP/2 or HTTP/1.1 target.
- Execute a parallel-request race with Burp Repeater tab groups and escalate volume or vary values with Turbo Intruder gates.
- Recognise multi-endpoint races where the check and the use live on different routes.
- Design invariant monitoring that detects logic abuse after the fact, and explain why request-signature detection does not.
- Recommend remediation in the correct order: atomic single-statement updates, database constraints, locking and idempotency keys — with rate limiting as a mitigation, never a fix.

## Topics Covered

This module contains **9 module-level notes** and **1 subfolder** (3 further notes).

| Note | Topic |
| --- | --- |
| [[Business-Logic-Flaw-Taxonomy]] | Five families of logic flaw — trust boundaries, flow order, numeric and currency handling, state-machine gaps, client-enforced constraints — with the four-stage discovery process (model the domain, build the rule ledger, map rules to entry points, run the negations), worked exploitation of each family, invariant-based detection, and family-specific fixes |
| [[Trust-Boundary-Confusion]] | Family A in depth — prices, discounts, roles, tenant identifiers and flow state that the server sent to the client and then believed on the way back; mass assignment, signed-but-unbound blobs, provenance headers, forged callbacks and inter-service assertions |
| [[Flow-Order-Bypass]] | Family B in depth — the four deviations (skip, repeat, resume, interleave) plus the stale-validation shape where a step's decision outlives the data it rested on, with the step-table method and flow-event detection |
| [[Numeric-and-Currency-Abuse]] | Family C in depth — sign, magnitude and silent wraparound, floating-point money and rounding direction, ISO 4217 minor-unit and currency confusion, and cross-layer parser disagreement, with the boundary corpus to sweep |
| [[Client-Enforced-Constraint-Bypass]] | Family E in depth — `min`/`max`/`maxlength`/`pattern`, `disabled` versus `readonly`, unrendered options, SPA route guards, client-side timers and the mobile client as just another view |
| [[Coupon-and-Discount-Stacking]] | The promotions rule surface: code reuse through normalisation and identity, stacking by array parameter and across modules, eligibility and expiry bypasses, referral self-dealing, and the missing discount floor |
| [[Mass-Action-Abuse]] | The volume dimension — batch parameters, bulk routes, GraphQL aliasing and filter-driven selectors that perform N operations inside one authorisation check and one rate-limit increment |
| [[Process-Timing-Attacks]] | How long a process takes, or the window it leaves open, as an oracle or an exploitable gap — timing side channels and race-adjacent windows the design assumed nobody could reach in time (`WSTG-BUSL-04`) |
| [[Payment-Functionality-Testing]] | The payment-specific case: gateway wiring, whether pricing survives the round trip through the client, and whether the order-to-confirmation flow can be skipped, replayed or reordered (`WSTG-BUSL-10`) |
| [[Business-Logic-and-Race-Conditions/Race-Conditions/Readme\|Race Conditions]] | Subfolder covering TOCTOU theory, classic web race targets, hidden sub-state detection, limit-overrun races, the single-packet attack, Burp and Turbo Intruder tooling, and atomicity-based remediation |

## Practical Labs

> [!note] Hands-on labs
> The PortSwigger Web Security Academy business-logic and race-condition tracks are the reference practice ground, and the race-condition labs are built specifically around the single-packet attack. Practise the mechanics on a target you control first: a small local app with a `SELECT balance` followed by an `UPDATE balance` in separate statements will race trivially, and fixing it with one conditional `UPDATE` teaches the remediation better than reading it. For logic flaws, the best exercise is not a lab at all — take any application you already know, build the rule ledger described in [[Business-Logic-Flaw-Taxonomy]], and design one request sequence per rule that would break it. Both halves of the module now have a guided lab in the course-wide collection: [[Lab-Business-Logic-Negative-Quantity]] (a self-hosted Node shop where a negative quantity inverts the total) and [[Lab-Race-Condition-Limit-Overrun]] (the single-packet attack against a Flask + SQLite shop). The capstone is [[Mini-Projects/Business-Logic-Assessment|Business Logic Assessment]].

## Best Practices

- Map the intended workflow before you attack it; you cannot spot an unintended path without knowing the intended one.
- Write the rule ledger down. A logic flaw you cannot state as a broken rule is a bug report the client will dispute.
- Question every "only once" and "at most N" rule in the application — each is a race candidate.
- Test the numeric edges on every quantity, price and duration field: zero, negative, the integer boundaries, and fractional currency.
- Always benchmark a single request first: status, response length and latency. The anomaly is only visible against a baseline.
- Fire requests in parallel, never in a fast loop — serial requests are almost always wider than the race window.
- Warm the connection pool with unrelated requests before releasing the real group, so TLS and TCP setup is not part of your timing jitter.
- Race the check and the use together when they live on different endpoints; grouping only identical requests misses multi-endpoint races.
- Watch for the subtle successes — negative balances, stacked discounts, duplicate confirmation emails, counters that overshoot — not just HTTP 200s.
- Retry a promising race several times; races are probabilistic and one negative run proves nothing.
- Reduce a proven attack to the smallest burst that still works before writing it up; a five-request proof is more credible and less destructive than a fifty-request one.
- Describe findings in business terms in the report ("a single £50 voucher can be redeemed nine times"), because that is what the client can act on.

## Security Considerations

> [!warning] Logic and race testing mutates real state
> Unlike an injection probe, these attacks work by successfully completing business transactions — dozens of them, concurrently. A race against a payment, order or provisioning endpoint creates real orders, moves real balances and can leave a production database in an inconsistent state that is genuinely hard to unwind. Test in a staging environment where at all possible, and never race an endpoint whose side effects you have not enumerated.

- Get explicit authorisation for high-concurrency testing; a gated burst of thirty requests can look identical to an attack to a defender or a rate-limiting appliance.
- Enumerate side effects before racing: emails, SMS, webhooks, third-party payment calls and stock decrements all fire per successful request.
- Use test accounts and the smallest possible monetary values; prove the flaw once rather than exhausting a live voucher pool.
- Agree a cleanup path with the client for the state you create — orders, redemptions and negative balances need reversing.
- Never race a live OTP or MFA endpoint belonging to a real user; use your own test identity.
- Defensively, remember that rate limiting narrows the window but does not close it — the correct fixes are atomic updates, unique database constraints, row locking and idempotency keys.
- Logic abuse leaves no malformed request to alert on, so detection has to be invariant-based: balances that cannot go negative, coupons that cannot be redeemed twice, orders whose totals must equal the sum of their lines.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Parallel requests all return the expected single-use result | The check and use may already be atomic, or your requests are not arriving close enough together; switch to a gated single-packet send before concluding the endpoint is safe. |
| Requests visibly arrive milliseconds apart | Per-request jitter from separate connections; use HTTP/2 single-packet delivery, or last-byte synchronisation if the target is HTTP/1.1 only. |
| Race succeeds intermittently | Normal — the window is narrow and probabilistic; repeat the gated burst several times and report the success rate alongside the finding. |
| The target only speaks HTTP/1.1 | The single-packet attack proper is unavailable; fall back to last-byte sync across many pre-opened connections with a gate. |
| Rate limiting blocks the burst | Warm connections first and keep the burst small, or check whether the limiter itself is the racy component — attempt counters are a classic TOCTOU target. |
| Requests in a burst appear to execute one after another | A per-user session lock is serialising them. Test whether the lock is per-session by racing from several sessions, or target an endpoint outside the locked path. |
| Nothing races on the obvious endpoint | The check and the use may be split across two routes; group the validating request and the consuming request together and race them as a set. |
| A tampered value is rejected but you suspect the check is client-side | Confirm where the constraint lives before assuming a bug: remove the client's constraint, replay the raw request, and see whether the server independently re-derives the value. |
| A logic flaw is reproducible but the client disputes impact | Restate it as a business outcome with a monetary or trust consequence, and show the minimal request sequence that produces it. |

## References

- [PortSwigger — Business logic vulnerabilities](https://portswigger.net/web-security/logic-flaws)
- [PortSwigger — Race conditions](https://portswigger.net/web-security/race-conditions)
- [PortSwigger Research — Smashing the state machine: the true potential of web race conditions](https://portswigger.net/research/smashing-the-state-machine)
- [OWASP WSTG — 4.10 Business Logic Testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/)
- [OWASP WSTG — 4.10.4 Test for Process Timing (WSTG-BUSL-04)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/04-Test_for_Process_Timing)
- [CWE-367 — Time-of-check Time-of-use (TOCTOU) Race Condition](https://cwe.mitre.org/data/definitions/367.html)
- [CWE-362 — Concurrent Execution using Shared Resource with Improper Synchronization](https://cwe.mitre.org/data/definitions/362.html)
- [CWE-840 — Business Logic Errors](https://cwe.mitre.org/data/definitions/840.html)
- [CWE-841 — Improper Enforcement of Behavioral Workflow](https://cwe.mitre.org/data/definitions/841.html)
- [CWE-602 — Client-Side Enforcement of Server-Side Security](https://cwe.mitre.org/data/definitions/602.html)

## Related Notes

- [[Business-Logic-Flaw-Taxonomy]] — the module's method note: five families, the rule ledger, and the negation process.
- [[Race-Conditions-and-TOCTOU]] — the module's core note on timing-based logic bypasses.
- [[Limit-Overrun-Races]] — the "only once / at most N" shape that accounts for most exploitable web races.
- [[Single-Packet-Attack]] — the HTTP/2 delivery technique that made narrow race windows routinely reachable.
- [[Trust-Boundary-Confusion]] — Family A: the value the server sent to the client and trusted on the way back.
- [[Flow-Order-Bypass]] — Family B: multi-step flows where the server never checks which steps you actually did.
- [[Numeric-and-Currency-Abuse]] — Family C: negative quantities, silent wraparound, floating-point money and currency confusion.
- [[Client-Enforced-Constraint-Bypass]] — Family E: every rule whose only enforcement is an HTML attribute or a line of JavaScript.
- [[Coupon-and-Discount-Stacking]] — the promotions rule surface, from code reuse to stacking to eligibility bypass.
- [[Mass-Action-Abuse]] — batch endpoints that perform many operations inside a single check.
- [[Business-Logic-Vulnerabilities]] — the broader logic-flaw overview, currently filed under Access Control Testing and slated to move here.
- [[File-Upload-Vulnerabilities]] — upload validation is a classic TOCTOU target where the checked bytes differ from the stored bytes.
- [[Rate-limiting]] — the control most often assumed to prevent races, and the one they routinely defeat.
- [[Burp-Repeater]] — tab groups and the parallel send used to deliver a synchronised burst without scripting.
- [[Burp-Turbo-Intruder]] — engines and gates for scripted, high-volume and multi-endpoint races.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content

## Navigation

- **Previous:** [[Modern-Web-and-API-Attacks/Readme|14. Modern Web & API Attacks]]
- **Home:** [[Readme|Course Home]]
- **Next:** [[Crypto-and-Configuration/Readme|16. Cryptography & Configuration]]
