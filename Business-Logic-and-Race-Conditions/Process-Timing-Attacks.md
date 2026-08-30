# Process Timing Attacks

`WSTG-BUSL-04` is the business-logic case for **process timing** — using how long a process takes, or the window a process leaves open, to learn something the application never meant to disclose or to act inside a gap the design assumed nobody could reach in time.

> [!warning] Authorised use only
> Several of the techniques below are indistinguishable from normal, if unlucky, traffic — a slow reservation flow, a delayed high-value order — and others need statistical volume to be provable. Agree scope and a data-cleanup plan before you hold open a real reservation, delay a real payment, or run a multi-sample timing sweep against a live login form.

---

## Overview

WSTG frames this case around two related ideas, both under the same test: **profiling by duration** — watching how long a task or response takes and inferring internal state from it — and **abusing a window** — a process that stays "open" (a session, a reservation, a quoted price) for longer than the design assumed an attacker would need to act on it.

Both are **business-logic** problems, not implementation bugs: the code runs exactly as written, and the flaw is that the *design* treated a duration as safe when it was not. That is also what separates this case from the two things it gets confused with:

- **Timing side channels used for enumeration** — "does the server take measurably longer to reject a valid username than an invalid one?" — are a real instance of process timing, but the vault's canonical treatment of that specific channel lives in [[Username-Enumeration-via-Response-Timing]], filed under identity/authentication (`WSTG-IDNT-04`/`WSTG-ATHN-03`) because that is the control it defeats. This note is the broader case: read that note for the enumeration mechanics, and this one for timing as a business-logic weapon more generally — profiling non-auth decisions, and windows an attacker can act inside.
- **Race conditions** are a *different* WSTG gap entirely: WSTG has **no dedicated case** for them. A race condition is two concurrent requests landing inside the same check-then-use window so both pass a check that should only let one through — a **concurrency** problem. Process timing, by contrast, is what a **single** request's duration reveals, or a window a **single** attacker exploits by waiting rather than by racing. [[Race-Conditions-and-TOCTOU]] and [[Limit-Overrun-Races]] own the concurrency case; this note owns the sequential-timing case. A practical tell: if the flaw needs many *simultaneous* requests to land inside a sub-millisecond gap, it's a race; if one *carefully timed* request (or one *delayed* one) is enough, it's process timing.

---

## How It Works

### Profiling by duration

Any code path whose execution time depends on a decision leaks that decision through the response clock, even when every other observable — status code, body, headers — is identical. WSTG's own examples span far more than login:

- **A gaming/lottery mechanism** that processes measurably slower immediately before a payout event. An attacker who bets the minimum and watches for the slowdown gets advance notice to raise the stake.
- **Authentication** — an invalid username returning faster than a valid one with a wrong password, because the expensive path (password hashing) only runs when the account exists. The same channel reappears in password-reset flows, where sending a real email is measurably slower than short-circuiting for an unknown address.
- **Any branch where one path is inherently more expensive** — a cache hit versus a cache miss, a fast-fail validation versus a full downstream lookup, a "no results" query versus a query that joins several tables. None of these are authentication-specific; any endpoint with a state-dependent expensive branch is a candidate.

The generic shape:

```text
IF <sensitive condition is true>:
    <expensive branch: hash, DB join, external call, downstream lookup>
ELSE:
    return immediately
```

A 20–100 ms difference is unusable on one request — network jitter dwarfs it — and reliably measurable across a moderate sample, because jitter is roughly zero-mean noise while the processing difference is a near-constant offset that survives averaging.

### Abusing a window

The second half of the case is about processes that stay open for an interval the business assumed was uninteresting to exploit:

- **Reservation locks.** A ticketing or seat-booking system that locks or reserves an item the moment it's requested, pending payment. An attacker who repeatedly reserves without ever completing checkout can hold enough inventory to block genuine sales — which is why real ticket vendors impose a short, hard checkout window (WSTG cites roughly five minutes as typical) and release the lock automatically when it expires.
- **Quoted prices with delayed confirmation.** A site that quotes a price at logon or at "add to basket" time and does not re-validate it at commit lets an attacker sit on the quote and only complete the order if the market moves in their favour — locking in a stale, lower price on a commodity or currency whose price moved up in the meantime. [[Numeric-and-Currency-Abuse]] covers the arithmetic once a bad price reaches the server; this note is about the *window* that lets a stale quote survive to be submitted at all.
- **Any "hold" with no expiry or a generous one** — a shopping-cart price lock, a discount code applied and left pending, a multi-step flow's earlier steps left unfinished — is the same shape: a decision made at time T that the server will still honour at time T+Δ, where Δ is large enough for an attacker to act on new information.

---

## Finding It

WSTG's own methodology is intentionally general — this class needs a misuse case built by hand, per application, because "what counts as a timing advantage" is domain-specific. In practice:

**1. Inventory time-dependent processes from documentation and behaviour**, not just code: read the terms and conditions, checkout copy, and help-centre pages for language like *"held for," "reserved until," "price valid for," "session expires in"* — these are the windows the business believes are safe.

**2. For duration-leaks, benchmark before building anything.** Twenty samples each for the two conditions you're comparing (real vs. fake account, cache-warm vs. cache-cold, existing vs. non-existing record), same otherwise-identical request, compare medians rather than single values:

```bash
for cond in known-real definitely-fake; do
  printf '%-24s' "$cond"
  for i in $(seq 20); do
    curl -sS -o /dev/null -w '%{time_total} ' \
      -X POST https://target.example.com/api/lookup \
      -d "id=$cond"
  done; echo
done
```

Overlapping ranges with clearly different medians still count as a leak — that is exactly what statistical sampling is for. Automate this rather than eyeballing individual requests: WSTG explicitly recommends tooling over manual timing analysis because it is more precise and repeatable.

**3. For window abuse, diagram the process and find its expiry.** Trigger the hold (reserve a seat, apply a discount, request a quote), then time how long the state actually persists before the server invalidates it — not how long the UI *claims* it will. Test the boundary directly: does the hold expire on schedule, does a page refresh or a re-request reset the timer, and does completing the flow after the documented window still succeed?

**4. Test whether staging the request changes the outcome.** Build the request in advance (proxy, script) so it can be fired at a precise moment rather than assembled live, then compare "submit immediately" against "submit after waiting past the documented window."

---

## Exploitation

### Stale-quote submission

1. Trigger the price quote (`GET /market/quote?symbol=XAU`) and capture it along with any token the server uses to bind the quote to a later submission.
2. Hold the confirmation request in an intercepting proxy rather than sending it.
3. Wait past whatever interval the UI's copy suggests the quote is valid for, monitoring the real market price via a public feed.
4. Release the held request only if the price has moved in your favour; drop it otherwise. If the order completes at the original quoted price after the delay, the server accepted a stale decision — the finding is that price validity was checked once, at quote time, and never re-checked at commit.

### Reservation-lock exhaustion

1. Trigger the "reserve" step for an item repeatedly, without ever completing checkout, and confirm each reservation independently decrements available inventory.
2. Measure how long a single reservation survives with no follow-up action — refresh, wait, and re-check availability at intervals to find the real expiry, which may differ from documented copy.
3. If the expiry is long, absent, or resettable by re-requesting, a small number of held reservations can lock out genuine buyers for the observed duration — report the actual measured window as the finding, not the documented one.

### Timing-based state disclosure outside authentication

The same measurement technique in *Finding It* applies to any endpoint with a state-dependent expensive branch: coupon-code validation (does checking a real, unexpired code take measurably longer than an unrecognised one?), referral-code lookups, or "does this order ID exist" endpoints that appear to return an identical 404 regardless of existence. Confirm the delta with the sampling loop above, then assess what the leaked bit is worth — a valid coupon code is worth less than a valid username, but a valid *unredeemed* high-value gift-card code is not.

---

## Impact

- **Enumeration or state disclosure that survives response-body normalisation** — identical status, identical bytes, and still distinguishable, because the clock is a channel the application doesn't control by controlling the response.
- **Sales or inventory blocked** by an attacker holding reservations open indefinitely with no cost.
- **Financial exposure from stale pricing** — an attacker who can act on new information before a quote's validity is enforced captures the difference, at the business's expense, on every favourable move.
- **A compounding effect with weak rate limiting**: profiling attacks need repeated samples, so a limiter that can be rotated or exhausted (see [[Username-Enumeration-via-Response-Timing]] for the header-rotation pattern) turns a slow, low-confidence leak into a fast, high-confidence one.

---

## Detection

- **Server-side timing instrumentation on any branch that differs by sensitive state** — record processing duration tagged by outcome (found/not-found, cache-hit/miss) and alert if the distributions diverge measurably. This is also the regression test that a constant-time fix actually stayed constant-time.
- **Alert on holds that outlive their documented window** — a reservation, quote or discount-application row still `PENDING` well past its intended TTL is either a background-job failure or an attacker probing the boundary; instrument the gap between "created" and "expected expiry," not just "created" and "resolved."
- **Volume is the tell for duration-profiling in progress.** A single slow request is noise — GC pauses and cold caches produce outliers routinely. Many repeated requests against the same endpoint, same shape, varying only the identifier under test, is the signature; alert on repetition per candidate rather than on any single response time.
- **Reconcile reservation/lock counts against completed transactions periodically** — a growing gap between "held" and "eventually paid" is the operational signature of window abuse, independent of any per-request signal.

---

## Remediation

1. **Make the work constant regardless of outcome.** Where a sensitive branch is cheaper than its alternative, pad the cheap path so both return in comparable time — WSTG's own phrasing is to add "extra steps or processing" so all outcomes return within an identical time frame, rather than trying to make the expensive path faster.
2. **Bound every hold with a short, enforced, server-side expiry**, and actively release the resource when it lapses rather than leaving it to be overwritten by the next write. Several ticket vendors already do this with an explicit checkout countdown; the pattern generalises to any reservation, quote, or pending-discount state.
3. **Re-validate at commit, not just at initiation.** A price, a discount eligibility, or an inventory check performed once at the start of a flow and trusted at the end is the root cause of both the stale-quote and the reservation-lock instances above; re-run the check immediately before the state-changing action.
4. **Rate-limit and monitor repetition per candidate**, not just per client — profiling needs many samples against the same target value, which is a detectable pattern independent of source IP.
5. **Design reviews should ask "what happens if this is held/delayed?" explicitly** for every window-bearing feature — reservations, quotes, pending applications — since the flaw is a design gap rather than a coding mistake, and the fix is cheapest before the feature ships.

---

## References

- [OWASP WSTG — 4.10.4 Test for Process Timing (WSTG-BUSL-04, v4.2)](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/10-Business_Logic_Testing/04-Test_for_Process_Timing)
- [CWE-208 — Observable Timing Discrepancy](https://cwe.mitre.org/data/definitions/208.html)

---

## Related

- [[Username-Enumeration-via-Response-Timing]] — the authentication-specific instance of duration profiling, with the full rate-limit-bypass mechanics; `WSTG-IDNT-04`/`WSTG-ATHN-03`, not this case.
- [[Race-Conditions-and-TOCTOU]] — the concurrency case WSTG has no dedicated ID for; use this note when one carefully timed request is enough, use that one when the flaw needs many simultaneous requests.
- [[Limit-Overrun-Races]] — the counter-racing worked example, for when a "held" window is defeated by concurrency rather than by waiting.
- [[Numeric-and-Currency-Abuse]] — what happens to the arithmetic once a stale or manipulated price reaches the server.
- [[Flow-Order-Bypass]] — stale-validation decisions more generally, where a check's answer outlives the state it was computed from.
- [[Payment-Functionality-Testing]] — quoted-price windows and time-delayed request tampering in the payment flow specifically (`WSTG-BUSL-10`).
- [[Business-Logic-Flaw-Taxonomy]] — where this case sits among the other business-logic families.
