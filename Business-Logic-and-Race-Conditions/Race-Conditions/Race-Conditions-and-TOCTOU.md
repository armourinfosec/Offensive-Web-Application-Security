# Race Conditions and TOCTOU

A **race condition** is a flaw where the security of an operation depends on the *timing* and *sequencing* of multiple events that the application assumes happen one-at-a-time, but which an attacker forces to happen concurrently. The most common class in web apps is **TOCTOU** — *Time-Of-Check to Time-Of-Use* — where the app **checks** a condition (balance, limit, validity) and later **uses** it, with an exploitable gap in between.

## The Core Concept: Check vs Use

```text
Time-Of-Check (TOC)      Time-Of-Use (TOU)
   |                          |
 read balance = $100       deduct $100  -->  balance = $0
   |                          |
   +---------- GAP -----------+
```

If two requests both pass the **check** before either reaches the **use**, both proceed. The classic "limit overrun":

```text
Request A: check balance(100) OK ... deduct 100  -> -100 ?!
Request B: check balance(100) OK ... deduct 100
```

The vulnerable window exists because *read* and *write* are not a single **atomic** operation. The attacker's job is to land many requests **inside the same window** (sub-millisecond apart) so they all observe the same stale state.

> Mental model: every "you can only do X once / X times" check is a race candidate. Ask: *what happens if I do it 50 times simultaneously?*

## Classic Web Targets

| Target | Stale check | Attacker payoff |
|--------|-------------|-----------------|
| **Coupon / voucher redemption** | "code not yet used" | Apply one coupon N times (stacked discount, free order) |
| **Balance / withdrawal / transfer** | "balance >= amount" | Withdraw more than you have; double-spend |
| **Gift card redemption** | "card has value" | Redeem one card to multiple accounts |
| **MFA / OTP brute** | "attempts < 3" / rate limit | Bypass attempt-limit; submit many OTP guesses before counter increments |
| **Account-limit bypass** | "user has < N items/invites/votes" | Exceed signup, like, vote, invite, review limits |
| **File-upload TOCTOU** | "uploaded file is a valid image" | Swap file content between validation and storage/move |
| **Password reset / email change** | "token valid for this user" | Confuse token-to-account binding |

### File-Upload TOCTOU pattern

Server validates a temp file, then later moves/processes it:

```text
1. POST upload  -> /tmp/abcd  (validated as PNG)
2. <attacker races a 2nd write replacing /tmp/abcd with a .php webshell>
3. Server moves /tmp/abcd -> /var/www/uploads/x.php  (uses stale "PNG" verdict)
```

Also seen with symlink swaps on the temp path. Defence is to validate *the same bytes you store* (hash + atomic move).

## Detecting Hidden Multi-Step States (Sub-States)

Many races exploit **transient sub-states** — a brief window where a database row is in an intermediate value before the app finalises it. These are invisible from the outside, so probe for them:

- **Benchmark first**: send one request, measure normal latency. The race window is usually < the round-trip time, so you *must* deliver requests in parallel, not serially.
- **Look for "magic" single-use actions**: redeem, apply, confirm, claim, vote, withdraw, verify.
- **Compare single vs concurrent outcome**: 1 request = expected; 20 parallel = anomalous (extra credit, multiple successes, negative balance).
- **Multi-endpoint races**: the check and the use may live on *different* endpoints (e.g. `GET /confirm` validates, `POST /apply` consumes). Race them together as a group.
- **Connection warming**: send unrelated "junk" requests first to open and warm the connection pool, then fire the real group, so TLS/TCP setup isn't part of the race jitter.

## The Single-Packet Attack

Network jitter (variable per-request latency) used to be the limiting factor — even "parallel" requests arrived spread out over several ms, wider than the race window. **The single-packet attack (James Kettle, 2023)** removes client-side jitter entirely:

- **HTTP/1.1** technique: **last-byte synchronisation**. Send the bulk of each request (all but the final 1 byte) over many connections, wait, then send the final bytes of all requests together. Server completes them near-simultaneously.
- **HTTP/2** technique: pack **multiple complete requests into a single TCP packet** (multiplexed streams in one packet). The server receives 20–30 requests in one packet and processes them with essentially zero inter-request delay — eliminating network jitter as a variable. This is the **single-packet attack** proper.

Result: requests hit the server within ~1 ms of each other, narrow enough to fit almost any race window.

## Exploitation Tooling

### Burp Repeater — "Send group in parallel"

The fastest manual approach in modern Burp:

1. Capture the target request, send to **Repeater**.
2. **Duplicate the tab** ~20–50 times (Ctrl+R repeatedly, or select & duplicate).
3. Add all tabs to a **group** (tab bar → create group).
4. On the group dropdown choose **"Send group in parallel"** — Burp automatically uses the **single-packet attack** (HTTP/2) or last-byte sync (HTTP/1).

This is usually enough to prove coupon/limit/OTP races without scripting.

### Turbo Intruder — `race.py`

For higher volume, scripted variation, or HTTP/1 last-byte sync, use the Turbo Intruder extension. Example single-packet race that fires 30 identical requests in one gate:

```python3
def queue requests is below

def queueRequests(target, wordlists):
    # one connection, single-packet attack engine
    engine = RequestEngine(
        endpoint=target.endpoint,
        concurrentConnections=1,
        engine=Engine.BURP2          # enables HTTP/2 single-packet attack
    )

    # Queue many requests but DO NOT send yet -- gate them
    for i in range(30):
        engine.queue(target.req, gate='race1')

    # Release the whole gate simultaneously
    engine.openGate('race1')

def handleResponse(req, interesting):
    # log status + a length so you can spot the anomalous "extra" successes
    table.add(req)
```

For **HTTP/1.1** last-byte sync instead, use a different engine config:

```python3
def queueRequests(target, wordlists):
    engine = RequestEngine(
        endpoint=target.endpoint,
        concurrentConnections=30,
        requestsPerConnection=1,
        engine=Engine.THREADED
    )
    for i in range(30):
        engine.queue(target.req, gate='race1')
    engine.openGate('race1')
```

Key ideas:
- **`gate`** holds requests back until **`openGate`** releases them together — this is what synchronises the attack.
- `Engine.BURP2` = single-packet attack (preferred, HTTP/2). Use last-byte sync only if the server is HTTP/1-only.
- Put a marker like `%s` in the request and supply a wordlist when racing *different* values (e.g. brute-forcing an OTP under the rate-limit window).

### OTP / MFA brute under a rate limit

Race condition lets you submit many guesses before the attempt-counter is incremented:

```text
POST /verify-otp  code=000000
POST /verify-otp  code=000001
... 30 guesses fired in one packet ...
```

If the counter check is not atomic, all 30 are accepted for evaluation against `attempts < 3`.

## Detection

The attacker-side probing above is about *finding* the window. This section is the defender's view: what a race actually looks like in your logs and your data once someone lands it.

- **Millisecond timestamps are the whole game.** The primary signal is *n* requests to the same single-use endpoint (`/redeem`, `/withdraw`, `/confirm`, `/verify-otp`, `/apply-coupon`) carrying the **same session cookie or bearer token**, arriving within a few milliseconds of one another. Access logs at second granularity destroy this signal completely — if your log format has no sub-second field, you cannot see this attack at all. Fix the log format before writing the rule.
- **Connection shape is anomalous, and proxies can see it.** A single HTTP/2 connection opening 20–50 streams to *one* path in one burst is not browser behaviour. On HTTP/1.1, last-byte synchronisation shows up as many concurrent connections whose requests stall mid-body and then all complete within the same millisecond — visible as an unusual gap between request-start and request-complete timestamps at the reverse proxy.
- **The durable evidence is in the data, not the traffic.** Many successful races leave no obviously malformed HTTP behind — every individual request was valid and got a `200`. Run **invariant queries** on a schedule and alert on violations: `balance < 0`; `COUNT(redemptions) > coupon.max_uses`; more than one redemption row per `(coupon_id, user_id)`; per-user item/vote/invite counts above the declared limit; sum of ledger entries not matching the account balance. These fire even when the HTTP evidence has rotated out of retention.
- **Count successes against the intended cardinality.** For an action that must succeed exactly once, log the *outcome* and alert when more than one request in a burst returns success. Two `payment.captured` events for one order, two `giftcard.redeemed` events for one card, or the same idempotency key producing two distinct results are unambiguous.
- **Counter-to-request ratio.** For attempt-limited flows, compare the number of `/verify-otp` requests observed at the proxy with the number of increments recorded on the attempt counter. A healthy ratio is 1:1; 30 requests against 3 increments is a non-atomic counter being raced, whether or not the guess succeeded.
- **Where locking exists, the race surfaces as contention.** Spikes in deadlocks, `could not serialize access` / serialization-failure errors, or lock-wait timeouts concentrated on a small set of hot rows often mean someone is hammering a protected path — the defence is holding, and the attempt is still worth investigating.

**False-positive shape.** Real users double-click submit buttons; mobile clients retry on flaky networks; browsers and link-prefetchers issue speculative duplicates. All of these produce near-simultaneous same-session duplicates, so duplicate-request alerting on its own will page you constantly. The discriminators are **volume** (a handful, not two), **tightness** (inside one round-trip, not a human's ~200 ms double-click), and above all **outcome** — a duplicate submit that yields exactly one success is a UX artefact; one that yields several successes is the vulnerability.

## Remediation

- **Atomic operations / single statement**: do the check and the mutation in one DB statement, e.g. `UPDATE wallet SET balance = balance - 100 WHERE id=? AND balance >= 100` and verify affected-rows = 1. No read-then-write gap.
- **Pessimistic locking**: `SELECT ... FOR UPDATE` to lock the row for the transaction's duration so concurrent transactions queue.
- **Optimistic locking**: version/etag column; update fails if the version changed since read, forcing a retry.
- **Database constraints**: `UNIQUE` constraints (e.g. one redemption row per `(coupon_id, user_id)`) make the DB itself reject the duplicate — the race becomes a constraint violation, not a logic bypass.
- **Idempotency keys**: client sends a unique key per logical action; server stores it and returns the *same* result for replays/duplicates instead of re-executing. Standard for payments.
- **Serialise per-resource**: queue or mutex keyed on the resource id (user, card, coupon) so operations on the same resource never overlap.
- **Avoid multi-step session state when possible**: collapse "validate then commit" flows; if unavoidable, lock across the whole sub-state lifecycle.
- **Rate limiting is not enough** — it reduces but does not close the window; always pair with atomicity/locking.

## Exam Checklist

- Find single-use / limited actions (redeem, withdraw, vote, confirm, upload).
- Duplicate request → Repeater group → **Send group in parallel**, compare to single-request baseline.
- Escalate volume / vary values with **Turbo Intruder** + gate + `Engine.BURP2`.
- Watch for negative balances, stacked discounts, duplicate successes, counter overruns.
- Remediation answer = **atomic DB update + unique constraint + idempotency key**.

## Related

- [[Business-Logic-Vulnerabilities]]
- OTP-and-MFA-Bypass
- [[File-Upload-Vulnerabilities]]
- [[Burp-Suite]]
- [[HTTP-Request-Smuggling]]
- [[Insecure-Direct-Object-References(IDOR)|Insecure-Direct-Object-Reference]]
