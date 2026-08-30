# Race Conditions

This subfolder covers race conditions and TOCTOU flaws — bugs where the security of an operation depends on timing, and an attacker wins by making many requests land inside the same window.

> [!info] Section hub
> Part of the **[[Business-Logic-and-Race-Conditions/Readme|Business Logic & Race Conditions]]** module.

## Overview

A race condition exists whenever an application reads a piece of state, makes a decision based on it, and then mutates it as a separate operation. Between the read and the write there is a gap. If two requests both pass the check before either performs the use, both proceed — and the "you can only do this once" rule quietly stops being true. That pattern has a name, **TOCTOU** (Time-Of-Check to Time-Of-Use), and once you learn to see it you find it everywhere: coupon redemption, balance withdrawal, gift-card claims, OTP attempt counters, invite and vote limits, and file-upload validation that inspects a temporary file the attacker can still overwrite.

The reason this is now a first-class testing technique rather than a curiosity is delivery. Race windows are frequently sub-millisecond, and ordinary "parallel" requests over separate connections arrive spread out by several milliseconds of network jitter — too wide to fit. The **single-packet attack** removes that jitter by multiplexing many complete HTTP/2 requests into one TCP packet, so the server receives and begins processing them essentially simultaneously; the HTTP/1.1 equivalent is **last-byte synchronisation**, where all but the final byte of each request is sent in advance and the last bytes are released together. Modern Burp implements both behind Repeater's parallel group send, which means proving a coupon or OTP race often needs no scripting at all.

This section holds **three notes** that divide the subject into theory, shape, and delivery.

[[Race-Conditions-and-TOCTOU]] is the conceptual entry point. It works through the check-versus-use model with diagrams, tabulates the classic web targets and their stale checks, covers the file-upload TOCTOU pattern, explains how to probe for hidden multi-step sub-states, introduces the single-packet attack and last-byte sync, gives Burp Repeater and Turbo Intruder recipes including gated `Engine.BURP2` and threaded last-byte configurations, walks the OTP brute-under-rate-limit case, and closes with a remediation hierarchy and an exam checklist.

[[Limit-Overrun-Races]] takes the single most common exploitable shape — "only once" or "at most N" enforced by a read, a decision, and a separate write — and turns it into a repeatable method: build the inventory of limited actions, baseline latency to estimate the window, use error-message differentials to detect a lookup preceding a mark, probe for per-session locks and idempotency layers that would defeat the attack anyway, then fire the minimum viable burst and reduce it. It covers four concrete shapes (coupon reuse, overdrawn balance, attempt-counter bypass, one-time-token multi-use), the multi-endpoint variant, data-layer detection, and a remediation ladder from a single conditional `UPDATE` up to row locking and idempotency keys.

[[Single-Packet-Attack]] is the delivery mechanism in its own right: why HTTP/1.1 cannot do it, what HTTP/2 framing changes, the practical size ceiling of 20–30 requests, how to confirm a target really speaks HTTP/2 end to end rather than being downgraded by a front end, connection warming, and how to read the result. It also states plainly what `curl` can and cannot do here.

You should already be comfortable with an intercepting proxy and have a basic grasp of database transactions before working through this material.

## Learning Objectives

By the end of this section you will be able to:

- Draw the TOCTOU gap for a given endpoint and explain precisely which state is stale during it.
- Enumerate the classic race targets in an application by hunting single-use and limited actions.
- Estimate whether a window is wide enough to be worth attacking, using latency baselines and error-message differentials.
- Rule out the two things that quietly defeat a race — per-session locking and an idempotency layer — before spending time on delivery.
- Explain why serial requests fail, what the single-packet attack changes, and why roughly 20–30 requests is the practical ceiling.
- Confirm a target speaks HTTP/2 end to end, and recognise a downgrading front end that silently removes the technique.
- Choose between HTTP/2 single-packet delivery and HTTP/1.1 last-byte synchronisation for a given target.
- Execute a race with Burp Repeater tab groups and escalate it with a gated Turbo Intruder script, warming connections first.
- Detect multi-endpoint races where the validating request and the consuming request are different routes.
- Reduce a proven race to the smallest burst that still succeeds, and report the success rate rather than a single lucky run.
- Design data-layer detection for overruns, and explain why request-signature detection does not work.
- Recommend the correct fix — atomic conditional update, unique constraint, row locking, or idempotency key — rather than reaching for rate limiting.

## Topics Covered

This section contains **3 notes**.

| Note | Topic |
| --- | --- |
| [[Race-Conditions-and-TOCTOU]] | Check-versus-use model, classic web race targets and their stale checks, file-upload TOCTOU, probing for hidden sub-states, the single-packet attack and last-byte synchronisation, Burp Repeater parallel groups, gated Turbo Intruder recipes, OTP brute under rate limits, and remediation via atomicity, locking, constraints and idempotency keys |
| [[Limit-Overrun-Races]] | The "only once / at most N" shape: the vulnerable code pattern, why the window is wider than expected, limits held outside the database, the seven-step predict-baseline-differential-lock-idempotency-probe-prove method, four exploitation shapes and the multi-endpoint variant, data-layer detection, and the remediation ladder from conditional `UPDATE` to idempotency keys |
| [[Single-Packet-Attack]] | HTTP/2 framing and why HTTP/1.1 cannot do it, the 20–30 request size ceiling, what the server sees, confirming HTTP/2 support and spotting a downgrading front end, Burp Repeater tab groups and Turbo Intruder delivery, connection warming, reading results, the limits of `curl`, and detection on both the offensive and defensive side |

## Practical Labs

> [!note] Hands-on labs
> The PortSwigger Web Security Academy race-condition labs are the reference exercises and are designed around single-packet delivery — start with the limit-overrun lab, then work up to the multi-endpoint and hidden-sub-state ones. For a local target, write a two-statement wallet endpoint (read balance, then update it) and race it until the balance goes negative, then rewrite it as one conditional `UPDATE ... WHERE balance >= amount` and confirm the race dies. That before-and-after is the single most useful exercise in this section. Follow it by adding a unique constraint to a redemption table and watching the second concurrent insert fail cleanly at the database rather than in application code. [[Lab-Race-Condition-Limit-Overrun]] in the course-wide collection is this folder's guided lab — a Flask + SQLite shop whose voucher limit falls to the single-packet attack, with the one-conditional-`UPDATE` fix applied and re-raced at the end.

## Best Practices

- Baseline with one request before racing: record status, response length and latency so anomalies are visible.
- Check for a per-session lock and an idempotency layer before investing in delivery — either one makes the burst pointless regardless of how well synchronised it is.
- Duplicate the request into a Repeater tab group of twenty to fifty and use the parallel group send before writing any script.
- Warm the connections with unrelated junk requests first, so TLS and TCP setup is not part of the race jitter.
- Use gates in Turbo Intruder — queue everything, then open the gate — so release is synchronised rather than merely fast.
- Prefer the HTTP/2 single-packet engine where the target supports it; reserve last-byte sync for HTTP/1.1-only targets, and confirm no front end is downgrading you.
- Keep the group inside the practical packet ceiling; more requests than fit in one packet reintroduce the jitter you were removing.
- Race the check endpoint and the use endpoint together when they differ, rather than only cloning one request.
- Repeat every attempt several times and record the success rate; races are probabilistic and a single failure is not a negative result.
- Reduce a successful attack to the smallest burst that still works before writing it up — it is more credible evidence and less destructive to reproduce.
- Look for the quiet successes — negative balances, stacked discounts, duplicate confirmations, counters that overshoot their limit.

## Security Considerations

> [!warning] A race completes real transactions, dozens of them
> Every request in a successful burst does something the application considers legitimate: it places an order, moves money, sends an email, decrements stock, calls a payment provider. Racing a production endpoint can therefore leave real state inconsistent in ways that are genuinely difficult to unwind. Prefer staging, enumerate side effects first, and never race an endpoint you have not scoped.

- Obtain explicit authorisation for high-concurrency testing; a synchronised burst is indistinguishable from an attack to a defender.
- Use test accounts and minimal values — prove the flaw once, do not drain a live voucher pool to demonstrate it.
- Enumerate downstream effects before firing: emails, SMS, webhooks, third-party charges and inventory decrements all multiply.
- Agree a cleanup and reversal path with the client for the orders, redemptions and balances you create.
- Never race an OTP or MFA endpoint bound to a real user's identity; use your own test account.
- Remember that the damage from a successful race persists in the data even after you stop testing — flag the inconsistent rows so the client can repair them.
- On the defensive side, treat rate limiting as a mitigation only — it narrows the window without closing it. The fix is atomicity plus a database-level constraint.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| All parallel requests behave like a single request | Either the operation is already atomic, or the requests are not landing together; switch to a gated single-packet send before concluding the endpoint is safe. |
| Requests arrive milliseconds apart | Per-connection jitter; use HTTP/2 single-packet delivery, or pre-open connections and use last-byte synchronisation. |
| Requests are clearly being processed one at a time | A per-session lock is serialising them — a session file lock or a per-user mutex. Race from several sessions, or find an endpoint outside the locked path. |
| The race succeeds only occasionally | Expected behaviour for a narrow window; repeat the burst and report the observed success rate as part of the finding. |
| Target does not support HTTP/2 | Single-packet delivery is unavailable; configure the threaded engine with one request per connection and release everything from one gate. |
| The client negotiates HTTP/2 but the race still fails | A front end may be downgrading to HTTP/1.1 upstream, so the requests reach the application spread out. Check the protocol on the back-end hop before blaming the target's code. |
| Adding more requests makes results worse | The group has exceeded what fits in one packet. Reduce it to the practical ceiling rather than increasing volume. |
| The rate limiter blocks the burst | Reduce volume and warm connections first — and check whether the attempt counter itself is the racy component, which is a common finding in its own right. |
| Duplicate requests all return success but only one takes effect | An idempotency layer is de-duplicating them. Vary the idempotency key or find the path that does not carry one. |
| Nothing races on the obvious endpoint | The check and use may be split across routes; group the validating and consuming requests and race them as a set. |
| Turbo Intruder fires but responses look identical | The gate was never opened, or the marker was not substituted; confirm the gate name matches and that the queued request actually differs where you intended. |

## References

- [PortSwigger — Race conditions](https://portswigger.net/web-security/race-conditions)
- [PortSwigger Research — Smashing the state machine: the true potential of web race conditions](https://portswigger.net/research/smashing-the-state-machine)
- [PortSwigger — Turbo Intruder extension](https://github.com/PortSwigger/turbo-intruder)
- [Burp Suite documentation — Sending requests in a group](https://portswigger.net/burp/documentation/desktop/tools/repeater/send-group)
- [RFC 9113 — HTTP/2 (IETF)](https://www.rfc-editor.org/rfc/rfc9113)
- [RFC 9112 — HTTP/1.1 message syntax and routing (IETF)](https://www.rfc-editor.org/rfc/rfc9112)
- [OWASP WSTG — 4.10.4 Test for Process Timing (WSTG-BUSL-04)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/04-Test_for_Process_Timing)
- [CWE-367 — Time-of-check Time-of-use (TOCTOU) Race Condition](https://cwe.mitre.org/data/definitions/367.html)
- [CWE-362 — Concurrent Execution using Shared Resource with Improper Synchronization](https://cwe.mitre.org/data/definitions/362.html)
- [CWE-799 — Improper Control of Interaction Frequency](https://cwe.mitre.org/data/definitions/799.html)

## Related Notes

- [[Race-Conditions-and-TOCTOU]] — the check-versus-use model and the classic target inventory.
- [[Limit-Overrun-Races]] — the "only once / at most N" shape and the method for proving it.
- [[Single-Packet-Attack]] — the HTTP/2 delivery technique the other two notes rely on.
- [[Business-Logic-Flaw-Taxonomy]] — where timing flaws sit among the other families of logic error.
- [[Business-Logic-Vulnerabilities]] — the wider logic-flaw family that races belong to.
- [[File-Upload-Vulnerabilities]] — upload validation is a classic TOCTOU target when the checked bytes are not the stored bytes.
- [[Rate-limiting]] — the control races most often defeat, and why it is a mitigation rather than a fix.
- [[HTTP-Request-Smuggling]] — shares the single-packet and connection-level delivery tradecraft.
- [[Burp-Repeater]] — tab groups and the parallel group send.
- [[Burp-Turbo-Intruder]] — engines, gates and scripted high-volume delivery.
- [[Business-Logic-and-Race-Conditions/Readme|Business Logic & Race Conditions]] — parent module hub

## Navigation

- **Home:** [[Business-Logic-and-Race-Conditions/Readme|Business Logic & Race Conditions]]
