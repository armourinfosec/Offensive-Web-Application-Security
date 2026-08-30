# Limit Overrun Races

A limit overrun is the most common exploitable race in web applications: an application enforces "only once" or "at most N" by reading a value, deciding on it, and writing it back as a separate operation, so concurrent requests all read the same permissive value and all proceed.

> [!warning] Authorised use only
> Every request in a successful overrun completes a real transaction — a real redemption, a real withdrawal, a real invite, a real charge to a payment provider. Racing an endpoint you have not scoped can leave a production database in a state that is genuinely hard to unwind, and the side effects (emails, SMS, webhooks, stock decrements) multiply with every request in the group. Test only with written authorisation, prefer staging, use minimum-value test data, and agree a reversal path before you start.

---

## Overview

**Limit overrun** is PortSwigger's name for the first and simplest family in their race-condition taxonomy, and it is where the overwhelming majority of real findings live. The pattern is always `if (limit not yet reached) → application work → consume the limit`, with nothing between the check and the use to stop another request performing the same check against the same unchanged state. Both requests believe they are the only one, both proceed, and the limit that existed on paper never existed in the data.

The four shapes you will meet in practice:

| Shape | The "limit" | What overrun looks like |
| --- | --- | --- |
| **Single-use coupon** | `redeemed = false` | One code applies five times; a 10% discount stacks to 50% |
| **Balance withdrawal** | `balance >= amount` | Withdrawing more than you hold; gift-card value duplicated across accounts |
| **Attempt counter** | `attempts < N` | Thirty OTP guesses against an "only 3 attempts" rule; lockout never triggers |
| **One-time token** | `token.used = false` | A reset, confirm, invite or CSRF token consumed several times |

All four are instances of [CWE-367 (TOCTOU)](https://cwe.mitre.org/data/definitions/367.html); the rate-limit case is additionally [CWE-799, Improper Control of Interaction Frequency](https://cwe.mitre.org/data/definitions/799.html).

> [!note] Scope of this note
> [[Race-Conditions-and-TOCTOU]] holds the check-versus-use model; [[Single-Packet-Attack]] holds the delivery mechanics. **This note owns the exploitable shapes and how to establish that a race window exists before firing a burst at production.**

---

## How It Works

### The vulnerable pattern in code

Almost every limit overrun reduces to two database round-trips that should have been one. Here it is in PHP:

```php
<?php
// VULNERABLE: read-then-write. Two statements, two round-trips, one window.
function redeemCoupon(PDO $db, string $code, int $userId): bool
{
    $stmt = $db->prepare('SELECT id, discount, redeemed FROM coupon WHERE code = ?');
    $stmt->execute([$code]);
    $coupon = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$coupon || $coupon['redeemed']) {   // <-- TIME OF CHECK
        return false;
    }

    applyDiscountToCart($db, $userId, $coupon['discount']);   // <-- the window

    $db->prepare('UPDATE coupon SET redeemed = 1 WHERE id = ?')
       ->execute([$coupon['id']]);                            // <-- TIME OF USE

    return true;
}
```

Twenty concurrent calls all run the `SELECT` before any runs the `UPDATE`, all see `redeemed = 0`, and all apply the discount. The `UPDATE` then sets the same row to `1` twenty times — perfectly consistent and completely useless. The secure counterpart collapses the check into the write and makes the database the arbiter:

```php
<?php
// SECURE: the check IS the write. The row lock is held across the condition.
function redeemCoupon(PDO $db, string $code, int $userId): bool
{
    $db->beginTransaction();

    // Conditional update: only one concurrent statement can match redeemed = 0.
    $stmt = $db->prepare('UPDATE coupon SET redeemed = 1, redeemed_by = ?
                           WHERE code = ? AND redeemed = 0');
    $stmt->execute([$userId, $code]);

    if ($stmt->rowCount() !== 1) {   // lost the race, or already redeemed
        $db->rollBack();
        return false;
    }

    applyDiscountToCart($db, $userId, discountFor($db, $code));
    $db->commit();
    return true;
}
```

An ORM hides the identical bug behind idiomatic-looking code:

```java
// VULNERABLE: JPA read-modify-write. em.find() is the check, the flush at commit
// is the use, and two transactions can load the same balance and both flush.
Wallet w = em.find(Wallet.class, userId);
if (w.getBalance().compareTo(amount) < 0) return false;
w.setBalance(w.getBalance().subtract(amount));
em.merge(w);
```

The secure form is the same collapse as the PHP one: a single bulk `UPDATE ... WHERE w.balance >= :amt` whose `executeUpdate()` return value must equal 1.

### Why the window is wider than you would think

The gap is not just two SQL statements — anything between the check and the use extends it: an outbound call to a payment, fraud-scoring or inventory service; PDF or image generation; a cache miss falling through to a slow store; ORM lazy loading; synchronous remote logging. Endpoints with high normal latency are therefore the best candidates, because the latency *is* the window: one taking 400 ms is far easier to race than one taking 4 ms, and a burst landing inside 400 ms does not even need the [[Single-Packet-Attack]].

### Where the limit is not in a database at all

Rate limiters and attempt counters are frequently in Redis, Memcached or process memory, and the same read-then-write bug applies:

```python
# VULNERABLE: GET, compare, SET. Three operations, two windows.
def allow_attempt(r, key, limit=3):
    attempts = int(r.get(key) or 0)     # TIME OF CHECK
    if attempts >= limit:
        return False
    r.set(key, attempts + 1, ex=900)    # TIME OF USE
    return True

# SECURE: INCR is atomic, so the counter and the decision are one operation.
def allow_attempt(r, key, limit=3):
    attempts = r.incr(key)
    if attempts == 1:
        r.expire(key, 900)
    return attempts <= limit
```

The vulnerable version is why a "3 attempts then lock" OTP control routinely accepts thirty guesses from one synchronised burst.

---

## Finding It

> [!important] Prove the window before you fire the burst
> Racing production is destructive. The cheap, low-volume diagnostics below tell you whether a window plausibly exists and how wide it is, and let you size the attack to the smallest group that will demonstrate it.

PortSwigger's published methodology is **predict → probe → prove**. In practice it expands into seven diagnostics, cheapest first.

### 1. Predict — build the inventory

List every endpoint that mutates something bounded — the verbs are a reliable index: *redeem, apply, claim, activate, withdraw, transfer, spend, confirm, verify, checkout, purchase, book, vote, invite, refer, register, reserve.* For each, write down the sentence the developer was implementing: *"a coupon can be redeemed once"*, *"at most five invites"*, *"three OTP attempts then lock"*. That sentence is the limit; if you cannot name it, there is nothing to overrun.

### 2. Latency baseline — how wide could the window be?

The endpoint's own processing time is the ceiling on the window. Measure it first, several times.

```bash
for i in $(seq 10); do
  curl -sS -o /dev/null --http2 -H 'Cookie: session=REDACTED' \
    -X POST -d 'coupon=PROMO10' \
    -w '%{http_code} %{size_download} %{time_starttransfer} %{time_total}\n' \
    https://target.example.com/cart/coupon
done
```

| Observation | What it suggests |
| --- | --- |
| `time_total` well above the site's static-asset latency | Real work happens between check and use — a wide, forgiving window |
| Latency proportional to something you control (cart size, quantity) | You may be able to *widen* the window with a bigger request body |
| Sub-10 ms and flat | Narrow window; you will need genuine single-packet delivery, not a shell loop |

### 3. Error-message differential — is there a lookup before a mark?

Send the same single-use value twice, sequentially, and read the second response closely.

```bash
for i in 1 2; do
  curl -sS --http2 -D - -o /dev/null -H 'Cookie: session=REDACTED' \
    -X POST -d 'coupon=PROMO10' https://target.example.com/cart/coupon
done
```

- **"This coupon has already been used"**, distinct from **"Invalid coupon"** — the application looks the code up, reads a state flag and reports on it. That is a read, and something must later write it. Strong candidate.
- **One generic error for both used and non-existent codes** — the state may be enforced by a unique constraint on insert rather than a flag check. Weaker, but the constraint may simply be missing.
- **A `409 Conflict` with a retry hint** — often optimistic locking already in place. Worth one burst; expect it to hold.

### 4. Session-lock probe — will your requests even run concurrently?

The diagnostic testers skip and then waste an afternoon on. Several frameworks serialise requests sharing a session, so your "parallel" group executes one at a time however well you synchronised it: **PHP's default file-based session handler** locks the session file at `session_start()` until the script ends or calls `session_write_close()`, and **classic ASP.NET session state** with a read-write handler takes an exclusive per-session lock for the whole request.

Probe by sending two slow requests in parallel on the same session and comparing wall-clock total against one request:

```bash
# Baseline, then the same request twice in parallel on the SAME session.
curl -sS -o /dev/null --http2 -H 'Cookie: PHPSESSID=REDACTED' \
  -w 'single: %{time_total}s\n' https://target.example.com/slow-endpoint

printf -- '--next\n--http2\nurl = "https://target.example.com/slow-endpoint"\nheader = "Cookie: PHPSESSID=REDACTED"\n%.0s' 1 2 > /tmp/lockprobe.conf
time curl -sS -o /dev/null -Z --parallel-immediate -K /tmp/lockprobe.conf
```

Two parallel requests taking ≈ the same time as one means **no session lock** — race away. Taking ≈ **twice** as long means the framework is serialising and your group will never overlap.

A lock does not end the test, it redirects it: use a **different session per request** (viable when the limit is on a shared resource such as a coupon rather than on your account), target an endpoint that does not touch the session, or find a path that calls the framework's early-release function. PortSwigger classifies **session-based locking** as its own taxonomy category precisely because it is a bypassable obstacle, not a fix.

### 5. Idempotency probe — is there a duplicate-suppression layer?

Send the same request twice carrying an identical `Idempotency-Key` header. If the second call returns the *same* response and creates no second record, a real idempotency layer exists and the endpoint is likely immune. If the header is ignored — or absent from the application's own requests entirely — note it: missing idempotency keys on a money-moving endpoint is worth reporting even when the race does not reproduce.

### 6. Probe — the minimum viable burst

Only now send traffic in parallel, and start small: two requests is enough to detect a window, twenty is for reliability.

```bash
# Two parallel POSTs sharing one HTTP/2 connection.
for i in 1 2; do
  printf -- '--next\n--http2\n-X POST\nurl = "https://target.example.com/cart/coupon"\ndata = "coupon=PROMO10"\nheader = "Cookie: session=REDACTED"\n'
done > /tmp/race2.conf

curl -sS -Z --parallel-immediate --parallel-max 2 -K /tmp/race2.conf \
  -w '%{http_code} %{size_download} %{time_total}\n' -o /dev/null
```

Then **check the resulting state**, not just the two responses — many applications return an error to every request in the group and commit every side effect anyway.

If two requests produce an anomaly, you have a window. If not, escalate delivery — a Repeater group of twenty on **Send group in parallel**, or Turbo Intruder with a gate — before concluding the endpoint is atomic. Only a synchronised single-packet group is evidence of absence; a shell loop is not.

### 7. Prove — reduce and repeat

Cut the group to the smallest number that still reproduces, re-run five to ten times, and record the success rate. *"Nine of twenty synchronised bursts of five requests produced a duplicate redemption"* is actionable; *"it worked once"* invites a dispute.

---

## Exploitation

### Shape 1 — redeeming a single-use coupon repeatedly

```http
POST /cart/coupon HTTP/2
Host: target.example.com
Cookie: session=REDACTED
Content-Type: application/x-www-form-urlencoded
Content-Length: 14

coupon=PROMO10
```

Duplicate to twenty tabs, group, **Send group in parallel**. The tell is not the responses — it is the cart total. Watch for the discount applying more than once, a total below zero, or shipping absorbed by stacked discounts; on some checkouts the discount stacks while the coupon still reads "used", so reload the cart. Worthwhile variant: race the **same coupon across different accounts** where it is globally rather than per-user single-use — which also sidesteps a session lock.

### Shape 2 — withdrawing past a balance

```http
POST /account/withdraw HTTP/2
Host: target.example.com
Cookie: session=REDACTED
Content-Type: application/json
Content-Length: 39

{"to":"ACCT-9021","amount":"100.00"}
```

With a balance of 100.00 and a group of ten, a vulnerable service produces multiple successful transfers and a final balance of −900.00 — or ten transfers and a balance of 0.00, where the last write wins and earlier deductions are lost. Economically identical to the attacker. The highest-value variant is **gift-card or store-credit** redemption: one card's value checked once and credited into several accounts at once.

> [!caution] This is the shape that does real damage
> Do not demonstrate it with a meaningful amount. Prove it with the smallest unit the system supports, capture the negative balance or duplicate ledger entry as evidence, and stop.

### Shape 3 — exceeding a rate limit or attempt counter

The counter is the limit, and the counter is racy — which is why "three attempts then lock" fails to stop OTP brute-forcing.

```http
POST /login/verify-otp HTTP/2
Host: target.example.com
Cookie: session=REDACTED
Content-Type: application/x-www-form-urlencoded
Content-Length: 11

code=000000
```

Queue a group where each request carries a **different** code, then release them together. In Turbo Intruder that means a `%s` marker in the request and a value per queued request:

```python
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=1, engine=Engine.BURP2)
    for code in range(0, 20):                       # target.req contains %s
        engine.queue(target.req, str(code).zfill(6), gate='otp')
    engine.openGate('otp')

def handleResponse(req, interesting):
    table.add(req)
```

Twenty guesses per burst against a six-digit code is not a brute force on its own — but repeated bursts, a four-digit code, or a long validity window turn a "protected" endpoint into an open one. Report it as an authentication finding as well as a race: see [[2FA-bypass-using-a-brute-force-attack]].

### Shape 4 — multi-use of a one-time token

Password-reset tokens, email-confirmation links, invite codes and single-use CSRF tokens are all `used = false` flags with the same read-then-write bug — `POST /reset-password` with `token=b0c2f1a9d4e7` twenty times in one group.

Consuming a token twice is mildly interesting alone. It becomes serious chained with a second flaw — a reset flow that binds the token to an account looked up from a *separate* request parameter, so racing lets a token issued for your account be consumed against someone else's ([[Authentication-Bypass-Chain-Discovery]]). Invite and referral codes are the same shape with direct commercial impact.

### The multi-endpoint variant

The check and the use are not always on the same route — `POST /cart/checkout` validates that the balance covers the cart, `POST /cart/confirm` deducts it and places the order. Racing `/cart/confirm` alone does nothing if it re-reads the balance; the win is to put **both** requests in one group so the confirm lands while checkout's validated state is still current. Burp Repeater groups accept heterogeneous requests — the send only requires a shared host, port and transport. The same shape appears in every "reserve then commit" and "authorise then capture" flow.

---

## Impact

| Aspect | Detail |
| --- | --- |
| Integrity | High — core invariants (balance ≥ 0, coupon used once, attempts ≤ N) become false in stored data |
| Financial | Direct and often unbounded: stacked discounts, over-withdrawal, duplicated store credit and referral payouts |
| Authentication | Attempt-counter overrun turns a "protected" OTP or login endpoint into a brute-forceable one |
| Severity | Medium to Critical depending on what the limit protects; a raceable withdrawal on a live wallet is Critical |
| Primary CWEs | [CWE-367](https://cwe.mitre.org/data/definitions/367.html), [CWE-362](https://cwe.mitre.org/data/definitions/362.html), [CWE-799](https://cwe.mitre.org/data/definitions/799.html) |
| OWASP WSTG | WSTG-BUSL-04, WSTG-BUSL-05 |

---

## Detection

### Data-layer detection — the reliable signal

The requests are individually valid, so the evidence lives in the data. Run invariant checks continuously.

```sql
-- Any coupon redeemed more times than its allowance.
SELECT c.code, c.max_redemptions, COUNT(r.id) AS actual
  FROM coupon c JOIN coupon_redemption r ON r.coupon_id = c.id
 GROUP BY c.code, c.max_redemptions
HAVING COUNT(r.id) > c.max_redemptions;

-- Balances that cannot exist, and tokens consumed more than once.
SELECT user_id, balance FROM wallet WHERE balance < 0;
SELECT token_id, COUNT(*) FROM token_use GROUP BY token_id HAVING COUNT(*) > 1;
```

### Application-layer detection

Once the code uses conditional updates, an `UPDATE` affecting **zero rows** means a request lost a race — graph it, because a burst of zero-row results is an attack in progress. Likewise alarm on **`UNIQUE` constraint violations**: the database catching what the application did not should be rare, so a spike is a signature. Log with sub-millisecond timestamps and a correlation ID, or a burst is indistinguishable from normal traffic, and reconcile nightly by re-deriving balances from the ledger.

### What does not detect it

Automated scanners see no malformed payload and no anomalous value — every request is exactly what the application documents. Per-request rate limiting evaluated after dispatch is too late, and if the limiter is itself a read-then-write counter it is the vulnerability rather than the control. At the network layer, ten or more requests completing on one HTTP/2 connection in the same millisecond is the only real signal; see [[Single-Packet-Attack]].

---

## Remediation

Fix the atomicity. Everything else is a delay tactic.

### 1. Collapse the check into the write

The single highest-value change. One statement, one row lock, affected-row count as the authority:

```sql
-- Only one concurrent statement can match redeemed = 0.
UPDATE coupon SET redeemed = 1, redeemed_by = :uid
 WHERE code = :code AND redeemed = 0;

-- The condition is re-evaluated under the row lock.
UPDATE wallet SET balance = balance - :amount
 WHERE user_id = :uid AND balance >= :amount;
```

Then **check the affected-row count and reject anything other than 1**. Skipping that check reintroduces the bug: the statement is atomic, but the application proceeds as though it succeeded.

> [!important] Isolation level is not a substitute
> Under PostgreSQL's default `READ COMMITTED`, a single `UPDATE ... WHERE balance >= :amount` is safe because the update re-evaluates its `WHERE` clause after acquiring the row lock. A separate `SELECT` then `UPDATE` is **not** safe under `READ COMMITTED`, nor under MySQL/InnoDB's default `REPEATABLE READ`, because the plain `SELECT` reads a snapshot and takes no lock. Read-then-write needs `SELECT ... FOR UPDATE`, or `SERIALIZABLE` with retry-on-serialisation-failure.

### 2. Let the database enforce the invariant

Constraints turn a lost race into an error instead of a silent duplicate, and they hold even when a future code path forgets the rule.

```sql
ALTER TABLE coupon_redemption ADD CONSTRAINT uq_coupon_per_user UNIQUE (coupon_id, user_id);
ALTER TABLE token_use         ADD CONSTRAINT uq_token_single_use UNIQUE (token_id);
ALTER TABLE wallet            ADD CONSTRAINT ck_balance_nonneg   CHECK (balance >= 0);
```

### 3. Lock the row where the logic genuinely cannot be one statement

Open a transaction, `SELECT ... FOR UPDATE` the row so concurrent transactions queue behind it, do the multi-step work, then update and commit. Keep it short — a `FOR UPDATE` held across an outbound call to a payment provider converts a race into a connection-pool outage.

### 4. Idempotency keys, atomic counters, per-resource serialisation

- **Idempotency keys** for anything that moves money or provisions. The client generates a unique key per logical action; insert it into a table whose primary key *is* that key, in the same transaction as the effect. The second concurrent request fails on the primary key and the handler returns the stored response — which also absorbs duplicates from retries and flaky networks.
- **Atomic counters.** `INCR`, `DECR`, `SETNX`, or a Redis Lua script that runs atomically on the server, so check-and-increment cannot be split the way `GET` then `SET` can. The secure `allow_attempt` above is the whole fix for a racy rate limiter.
- **Per-resource serialisation.** A distributed lock or work queue keyed on the coupon, card or account. Right when several services are involved and no single database can arbitrate; wrong when a conditional `UPDATE` would have done, because it costs latency and adds failure modes.

### Controls that are mitigations, not fixes

Rate limiting reduces attempts per unit time but does nothing to window width and is often racy itself; CAPTCHA and proof-of-work raise the cost of each burst while the first burst still succeeds; session locking serialises one session and is bypassed with multiple sessions against a shared resource; WAF rules see twenty individually valid requests and allow all twenty.

### Fix the data too

A patch stops new overruns; it does not undo committed ones. Any remediation plan needs a reconciliation pass — re-derive balances from the ledger, revoke duplicate redemptions, void duplicated credit, expire multiply-consumed tokens.

---

## References

- [PortSwigger Web Security Academy — Race conditions](https://portswigger.net/web-security/race-conditions)
- [PortSwigger Research — Smashing the state machine: The true potential of web race conditions (James Kettle, 9 August 2023)](https://portswigger.net/research/smashing-the-state-machine)
- [OWASP WSTG — 4.10.4 Test for Process Timing (WSTG-BUSL-04)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/04-Test_for_Process_Timing)
- [CWE-367 — Time-of-check Time-of-use (TOCTOU) Race Condition](https://cwe.mitre.org/data/definitions/367.html)
- [CWE-799 — Improper Control of Interaction Frequency](https://cwe.mitre.org/data/definitions/799.html)
- [PostgreSQL documentation — Transaction isolation and concurrency control](https://www.postgresql.org/docs/current/transaction-iso.html)
- [PHP Manual — `session_write_close()` and session file locking](https://www.php.net/manual/en/function.session-write-close.php)

---

## Related

- [[Race-Conditions-and-TOCTOU]] — the check-versus-use model, the full target inventory, and the sub-state probing this note builds on.
- [[Single-Packet-Attack]] — the HTTP/2 delivery technique that makes narrow windows reproducible.
- [[Business-Logic-Flaw-Taxonomy]] — where timing flaws sit relative to trust-boundary, flow-order and numeric errors.
- [[Rate-limiting]] — the control overrun races most often defeat, and why it is a mitigation.
- [[Brute-Force-Protection-Rate-Limiting]] — attempt counters and lockout logic as race targets.
- [[Password-Reset-Broken-Logic]] — one-time reset tokens and the account-binding assumptions a race can break.
- [[Burp-Repeater]] — tab groups and the parallel send modes used to deliver the burst.
- [[Burp-Turbo-Intruder]] — gates, engines and wordlist-driven groups for higher volume.
- [[Source-Code-Review-Methodology]] — finding read-then-write pairs in source before touching the network.
