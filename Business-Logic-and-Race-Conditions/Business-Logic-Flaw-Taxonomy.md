# Business Logic Flaw Taxonomy

Business-logic testing stops being "look for weird stuff" once you have a taxonomy: five recurring families of broken assumption, each with its own probe, its own tell, and its own fix.

> [!warning] Authorised use only
> Logic testing works by *successfully completing* transactions the application considers legitimate — real orders, real refunds, real provisioning, real emails. There is no malformed payload to make the intent obvious and no scanner to blame. Test only with written authorisation, prefer a staging environment, use minimum-value test data, and agree in advance how the state you create will be reversed.

---

## Overview

A business-logic flaw is a vulnerability where every request is well-formed, every field holds a legal value, every input passes validation — and the application still does something it was never meant to do. There is no injected metacharacter, so nothing for a scanner to match on. The bug lives in the gap between the domain model in the developer's head and the model enforced in code. That gap is not random; it falls into recognisable families, and naming the family tells you which probe to run:

| Family | The broken assumption | Primary CWE |
| --- | --- | --- |
| **A — Trust-boundary errors** | "This data came from somewhere trustworthy" | [CWE-472](https://cwe.mitre.org/data/definitions/472.html) |
| **B — Flow-order assumptions** | "Step 3 only runs after steps 1 and 2" | [CWE-841](https://cwe.mitre.org/data/definitions/841.html) |
| **C — Numeric and currency handling** | "A quantity is a small positive integer and money is a number" | [CWE-190](https://cwe.mitre.org/data/definitions/190.html), [CWE-1339](https://cwe.mitre.org/data/definitions/1339.html) |
| **D — State-machine gaps** | "An order can never go from *shipped* back to *cart*" | [CWE-841](https://cwe.mitre.org/data/definitions/841.html) |
| **E — Client-enforced constraints** | "The UI will not let them do that" | [CWE-602](https://cwe.mitre.org/data/definitions/602.html) |

A sixth dimension cuts across all five: **timing and frequency**. Any rule expressed as "only once" or "at most N" can be defeated by concurrency rather than by content, which is why race conditions get their own subfolder — [[Race-Conditions-and-TOCTOU]], [[Limit-Overrun-Races]] and [[Single-Packet-Attack]] — and are not repeated here.

> [!info] Which note owns what
> The vault has two general logic notes and they are not duplicates. [[Business-Logic-Vulnerabilities]], in `Access-Control-Testing/`, is the **introductory overview** — what a logic flaw is, worked examples by symptom (workflow bypass, price manipulation, feature abuse, missing state validation), impact, root causes, prevention, and the logic-versus-technical comparison. Read it first. **This note**, in `Business-Logic-and-Race-Conditions/`, owns the **taxonomy and testing method**: the five families above, the rule-ledger technique, per-family probes, and family-specific remediation. `Business-Logic-Vulnerabilities.md` sits under Access Control Testing for historical reasons and is slated to move here; until it does, treat it as the primer and this note as the working method.

---

## How It Works

### Family A — Trust-boundary errors

The question is not *"is this input validated?"* but *"where did it come from, and does the code know?"* — data crossing from an untrusted origin into a code path that treats it as trusted:

- **Unverified third-party callbacks.** A payment provider posts to `/webhook/payment` and the handler marks the order paid; if the signature is unverified, or verified only when the header happens to be present, anyone can post it.
- **Header trust.** `X-Forwarded-For`, `X-Real-IP`, `X-Original-URL` or a bespoke `X-Internal-Request`, forwarded verbatim by a proxy that does not strip it.
- **Inter-service trust.** Service B accepts a `user_id` from Service A because "only A can reach B" — until an SSRF or misconfigured ingress can.
- **Round-tripped state and mass assignment.** A price, role or tenant id sent to the client and trusted on return; or a JSON body bound onto a domain object, setting `is_admin` or `credit_balance` fields the form never rendered.

The tell is a value the *user* has no business choosing. If a field exists that the UI never lets you edit, ask why the server accepts it.

### Family B — Flow-order assumptions

A multi-step process — `/cart → /checkout/address → /checkout/payment → /checkout/confirm` — is a sequence in the developer's mind and four independent URLs in reality, postable at any time, in any order, any number of times, from any session state. Nothing in HTTP enforces order.

The assumptions worth attacking: **skipping** (post the final step without the earlier ones — does confirm re-verify payment, or trust a session flag?), **repeating** (two address submissions, two payment authorisations, two discount applications), **interleaving** (two flows in one session completed alternately — flow state not keyed by a flow id will blend them), and **stale step state** (complete step 2, change the underlying cart or currency, then finish — was step 2's decision re-validated?).

This family overlaps with access control: a multi-step process with no authorisation check on one step is both a flow-order flaw and a broken-access-control finding. See [[Multi-step-process-with-no-access-control-on-one-step]].

### Family C — Numeric and currency handling

Three distinct bugs get lumped together here and need separating, because the fixes differ.

**C1 — Sign.** The developer wrote "quantity" and meant "a positive integer". Nothing enforced the positive.

```php
<?php
// VULNERABLE: no lower bound on quantity.
$qty  = (int) $_POST['quantity'];
$line = $qty * getPrice($_POST['sku']);   // qty = -3, price 19.99 -> line = -59.97
$cart->addLine($_POST['sku'], $qty, $line);
$cart->recalculateTotal();                // total drops by 59.97

// SECURE: bound it server-side before it reaches any arithmetic.
if ($qty < 1 || $qty > MAX_QTY) { throw new ValidationException('quantity'); }
```

A negative line item subtracts from the order total; paired with one legitimate item the total can be driven to a small positive number, to zero, or negative — at which point some integrations refund the difference. The same trick appears as a negative transfer amount, a negative refund, or negative loyalty-points redemption.

**C2 — Precision and rounding.** Money is not a float. Binary floating point (IEEE 754 `binary64` — PHP's `float`, JavaScript's `Number`, Python's `float`) cannot represent most decimal fractions exactly.

```python
# VULNERABLE: money in binary floating point.
0.1 + 0.2        # -> 0.30000000000000004
19.99 * 3        # -> 59.97000000000001
round(2.675, 2)  # -> 2.67, because 2.675 is stored as slightly less

# SECURE: exact decimal arithmetic with an explicit rounding rule.
from decimal import Decimal, ROUND_HALF_UP
(Decimal("19.99") * 3).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)   # 59.97
```

This becomes exploitable rather than merely wrong through **rounding direction** (half-up in the customer's favour on every line rewards splitting one order into many single-item orders), **sub-minor-unit amounts** (`0.001` accepted, rounded up on credit and down on debit — the salami attack at volume), **currency substitution** (`100` as 100 JPY, which has no minor unit, versus 100 USD, which is 10,000), and **rounding applied per line versus at the total**.

**C3 — Integer limits.** A quantity or amount exceeding the storage or arithmetic width. In Java, `int quantity = 2147483647; int total = quantity * 1999;` wraps silently to a negative number — `int` arithmetic does not throw on overflow. The fix is the same two-part shape as C1: bound the input against an explicit maximum, then compute in `BigDecimal` (or `decimal`/`Decimal`), which cannot silently wrap.

Values worth trying on every numeric field: `0`, `-1`, `2147483647`, `2147483648`, `4294967295`, `9007199254740991` (JavaScript's `Number.MAX_SAFE_INTEGER`), `9007199254740993`, `1e308`, `NaN`, `Infinity`, `0.0000001` — each as a string and as a JSON number, because layers parse them differently and the bug is usually in the disagreement. Storage width matters too: a MySQL signed `INT` holds −2,147,483,648 to 2,147,483,647, so validating in a 64-bit language and storing in a 32-bit column leaves a boundary the validation never sees.

### Family D — State-machine gaps

Family B is about the *order of steps in a flow*; Family D is about the *lifecycle of an object* — a different bug with a different fix. Every domain object with a status field has an implicit state machine, and almost nobody writes it down.

The legal machine for an order is `PENDING -pay-> PAID -ship-> SHIPPED -deliver-> DELIVERED`, with `PENDING|PAID -cancel-> CANCELLED -refund-> REFUNDED`. What you test is every arrow that is *not* drawn: `DELIVERED -> CANCELLED` (cancel after receiving the goods), `REFUNDED -> REFUNDED` (refund twice), `CANCELLED -> PAID` (revive a cancelled order), `SHIPPED -> PENDING` (re-edit the cart after dispatch).

The implementation bug is always the same: the handler checks *whether the object exists and belongs to you*, then applies the transition — without checking whether that transition is legal **from the current state**.

```php
<?php
// VULNERABLE: authorisation is checked, the transition is not.
public function refund(int $orderId): void
{
    $order = $this->orders->findForUser($orderId, $this->currentUserId());
    if (!$order) { throw new NotFoundException(); }

    $this->payments->refund($order->paymentRef, $order->total);   // no state check
    $order->status = 'REFUNDED';
    $this->orders->save($order);
}
```

Call it twice and the provider is asked to refund twice. The status is *set*, never *guarded*; the secure form is the transition-table guard under Remediation. Adjacent instances: a subscription downgraded and re-upgraded to reset a trial; a KYC record re-submitted after approval to change the verified name; a shipment marked returned without ever being shipped.

### Family E — Assumptions about client-enforced constraints

The distinction from Family A is worth holding: A is about *where the data came from*, E is about *where the rule was enforced*. Here the server has the data and will act on it — the only thing that ever stopped a user was the browser.

- **Hidden inputs.** `<input type="hidden" name="price" value="19.99">` — still the most common finding in immature applications.
- **Disabled and readonly fields.** A `disabled` input is not submitted at all, so the server takes a "field absent" path that may default to something more permissive; a `readonly` input *is* submitted and is entirely under the user's control.
- **Client-side validation only.** `maxlength`, `min`, `max`, `pattern`, `required` and any JavaScript check are UI conveniences; unrepeated on the server they are decoration.
- **Options and actions not rendered.** A `<select>` offering `standard` and `express` while the backend also accepts `free`; an "approve" button hidden from non-admins while the endpoint checks nothing — see [[Access-Control-Vulnerabilities-in-Web-Applications]]. Enumerate what the backend accepts, not what the UI offers, and remember a mobile or thick client is just another view: two clients, one API, one enforcement point — and it is not in the client.

---

## Finding It

The method that turns this from intuition into a repeatable pass is the **rule ledger**. It has four stages, and the first two involve no requests at all.

### Stage 1 — Model the domain

Before touching a request, write down the **actors** (visitor, user, seller, support agent, admin, service account, integration), the **objects** (order, cart, coupon, wallet, subscription), each object's **states**, and its **transitions** — which actor may move it from which state to which, and crucially which arrows do *not* exist. Read the help centre, terms of service and pricing page while you are at it: those state the business rules in plain language, which is exactly what you need and exactly what the code may not enforce.

### Stage 2 — Build the rule ledger

Walk the application and write down every sentence containing **only, must, at most, at least, before, after, never, unless, once**. Each is a rule, and each rule is a test case.

| # | Rule (as stated) | Where enforced? | Negation to test |
| --- | --- | --- | --- |
| 1 | A coupon can be used once per customer | Unknown | Use it twice; use it concurrently |
| 2 | You cannot order more than 10 of an item | `max="10"` in HTML | Send `quantity=11`, `-1`, `2147483648` |
| 3 | Shipping is free above £50 | Server | Add £51, apply a coupon dropping it to £30 — is shipping still free? |
| 4 | An order can only be cancelled before dispatch | Unknown | Cancel a `SHIPPED` order |
| 5 | Payment must complete before confirmation | Unknown | POST `/checkout/confirm` directly |

The "Where enforced?" column is the one that matters. Any row whose honest answer is *"the UI, as far as I can tell"* is a Family E candidate. Any row you cannot answer at all is a test you must run.

### Stage 3 — Map rules to entry points

You cannot test a rule you cannot reach. Enumerate the real attack surface, not the rendered one — see [[Identify-Application-Entry-Points]]. Record the intended flow through a proxy so you have a clean reference to deviate from (`mitmproxy` 12.2.3 is installed here; `-w` writes a flow file, `-r` reads one back):

```bash
mitmdump --listen-port 8080 -w /tmp/intended-flow.mitm     # record one correct run
mitmdump -r /tmp/intended-flow.mitm --flow-detail 3        # enumerate the step order
```

Hunt for parameters the UI never sends with `arjun -u https://target.example.com/checkout/confirm -m POST --headers "Cookie: session=REDACTED" -t 5 --stable -oT /tmp/params.txt`. A `price`, `discount`, `role`, `status` or `is_admin` parameter the endpoint honours but the form never renders is a Family A or E finding on its own. Enumerate unshown flow steps with `ffuf -u https://target.example.com/checkout/FUZZ -w <wordlist> -H 'Cookie: session=REDACTED' -mc 200,201,204,301,302,401,403,405 -t 20`.

### Stage 4 — Run the negations

For each rule, run its negation and **check the resulting state, not just the response**. Logic flaws frequently return a generic error while committing the effect anyway. Reload the cart, re-read the balance, re-query the order status, check the emails.

The fastest probe per family: **A** send the callback, header or field yourself and see whether the server distinguishes your copy from the real one; **B** POST the last step first, then repeat one step twice, then interleave two flows in one session; **C** substitute `-1`, `0`, `2147483648`, `0.001` and a foreign currency code into every amount and quantity; **D** perform each transition from a state where it should be illegal, especially twice in a row; **E** strip every client-side control — `disabled` field values, out-of-range `min`/`max`, unrendered options. The concrete requests for each are in the Exploitation section below.

> [!tip] Two rules that catch most of the misses
> **Change one thing after it has been validated.** Complete the step that checks a value, change the value, then complete the flow. Re-validation at commit is the check developers forget most often.
>
> **Do the legal thing twice.** Almost every state-machine gap and half the numeric bugs surface from a plain, unmodified replay of a legitimate request.

---

## Exploitation

One concrete request per family. Each is well-formed and every value is legal — that is the point.

### A — Forging a trusted callback

```http
POST /webhook/payment HTTP/2
Host: target.example.com
Content-Type: application/json

{"event":"payment.succeeded","order_id":"ORD-4471","amount":"0.00","currency":"GBP"}
```

Test in this order: **no signature header at all** (many handlers verify only when one is present); an **empty** signature header; a **valid signature over different content**, if verification hashes the wrong bytes; and the correct event with a **mismatched `amount`**, if the handler trusts the event rather than reconciling against its own record. The header variant is the same idea — `X-Forwarded-For: 127.0.0.1` plus `X-Internal-Request: true` on `GET /admin/reports`.

### B — Skipping a step, and the stale-validation variant

`POST /checkout/confirm` with `order_id=ORD-4471`, sent directly with no prior `/checkout/payment`. The more productive variant attacks a decision that outlived its data:

```text
1. POST /checkout/address   -> validated; session records shipping = £0 (over threshold)
2. POST /cart/remove        -> remove items so the total falls below the threshold
3. POST /checkout/confirm   -> is shipping recalculated, or is the session value trusted?
```

Nothing in step 3 is malformed. The flaw is that step 1's decision outlived the data it rested on.

### C — Numeric abuse

`POST /cart/add` with `{"sku":"WIDGET-01","quantity":-3}`. If the response shows a negative line total, check whether the *order total* absorbs it and what happens at payment: negative line accepted → total reduced → total ≤ 0 → payment step skipped, or refunded as credit. The currency variant is easy to overlook — `POST /payments/charge` with `{"amount":"100","currency":"JPY"}` against a GBP-priced order settles £100 for about 100 yen. Then sweep the C3 boundary values across every numeric field from Stage 3, comparing **response length** rather than status code, since the status often stays `200` throughout.

### D — Illegal transitions

Send `POST /orders/ORD-4471/refund` twice in a row and check the payment provider's ledger, not the application's UI. Then send it against an order in each status you can reach, building a matrix of rows `PENDING / PAID / SHIPPED / DELIVERED / CANCELLED / REFUNDED` against columns `cancel / refund / ship / edit cart`. Every accepted cell that should have been rejected is a finding, and the completed matrix is exactly the evidence a developer needs to write the guard.

### E — Removing the client's constraints

`POST /cart/checkout` with `sku=WIDGET-01&quantity=1&price=0.01&shipping=free&currency=GBP` strips three constraints at once: `price` was a hidden field, `shipping=free` was not among the rendered options, and `quantity` ignores the form's `max`. Test them **one at a time** — all three together tells you nothing about which the server honours. The disabled-field case cuts both ways, so probe both: `POST /profile/update` with `account_tier=enterprise` present, then again with the field *absent*, since a field the browser never submits may hit a server-side default more permissive than the rendered value.

---

## Impact

| Aspect | Detail |
| --- | --- |
| Integrity | The dominant impact across all five families — the application's own invariants become false in stored data |
| Financial | Often the headline finding: goods obtained free or near-free, duplicated refunds, stacked discounts, sub-minor-unit skimming |
| Severity range | Informational (a fraction-of-a-penny rounding discrepancy) to Critical (arbitrary free purchase, duplicated refunds at scale) |
| CWE coverage | [CWE-840](https://cwe.mitre.org/data/definitions/840.html) (category), [CWE-841](https://cwe.mitre.org/data/definitions/841.html), [CWE-602](https://cwe.mitre.org/data/definitions/602.html), [CWE-472](https://cwe.mitre.org/data/definitions/472.html), [CWE-190](https://cwe.mitre.org/data/definitions/190.html), [CWE-191](https://cwe.mitre.org/data/definitions/191.html), [CWE-1339](https://cwe.mitre.org/data/definitions/1339.html) |
| OWASP WSTG | WSTG-BUSL-01 through WSTG-BUSL-10 (BUSL-10 is a v5.0-dev addition) |

> [!note] Reporting these well
> A logic finding is disputed more often than an injection finding, because the client's first reaction is "but nobody would do that". Write it as a **business outcome plus a minimal reproduction**: "a customer can obtain any order free of charge by adding one negative-quantity line item — three requests, below" beats "input validation weakness in the quantity parameter" every time.

---

## Detection

Logic flaws are invisible in request logs because the requests are valid. Detection has to happen where the *consequences* are visible.

### Invariant monitoring — the primary control

Write the domain rules as continuously-evaluated assertions over the data. These catch exploitation whether or not anyone ever identifies the technique.

```sql
-- Family C: quantities out of range, and totals that disagree with their lines.
SELECT id, order_id, sku, quantity FROM order_line
 WHERE quantity < 1 OR quantity > 1000 OR line_total < 0;

SELECT o.id, o.total, SUM(l.line_total) AS computed
  FROM orders o JOIN order_line l ON l.order_id = o.id
 GROUP BY o.id, o.total HAVING o.total <> SUM(l.line_total);

-- Family D: objects that reached a state by an undrawn transition.
SELECT order_id, from_status, to_status FROM order_status_audit
 WHERE (from_status, to_status) NOT IN (
        ('PENDING','PAID'), ('PAID','SHIPPED'), ('SHIPPED','DELIVERED'),
        ('PENDING','CANCELLED'), ('PAID','CANCELLED'), ('CANCELLED','REFUNDED'));
```

The Family A equivalent is a left join from the webhook table to your own outbound `payment_intent` records: any callback with no matching intent changed state without your system ever having asked for it.

### Application-level signals

**Log every state transition** with actor, from-state, to-state and timestamp — without a transition audit table, Family D is undetectable after the fact. **Reject and alert, never reject silently**: a guard refusing an illegal transition or an out-of-range quantity is a security event, and a spike is an attack. **Reconcile nightly** against the source of truth. And **alert on flow-order anomalies** — a session reaching `confirm` with no preceding `payment` event is a Family B attempt whether or not it succeeded.

### What does not work

Scanners and WAFs have no signature to match; every request is one the application documents. Input-validation review alone misses Families B, D and much of A, because the values are legal and it is the *sequence* or *provenance* that is not. And testing without domain knowledge cannot spot an unintended path without knowing the intended one — which is why Stage 1 is not optional.

---

## Remediation

### Cross-cutting principles

1. **The server holds the model; the client holds a view of it.** Any value determining price, entitlement, identity or state is looked up server-side; if it must travel through the client, integrity-protect it and re-validate on return.
2. **Re-validate at commit, not only at entry** — the data may have changed since step *n* decided.
3. **Deny by default.** Unrecognised transition, unlisted option, unexpected field: reject, never default.
4. **Write the invariants down and assert them** — at commit, and as a monitored production query.

### Family-specific fixes

| Family | Fix |
| --- | --- |
| **A — Trust boundary** | Verify webhook signatures over the exact raw body with a constant-time comparison, and **fail closed when the signature is absent**. Reconcile every callback against your own outbound record. Strip and re-set forwarding headers at the edge. Bind request to object with an explicit allow-list, never automatic mass assignment. |
| **B — Flow order** | Give each flow a server-side id and store progress server-side, keyed to that id and the session. Require the previous step's completion as a precondition on every subsequent step. Make each step idempotent, and expire abandoned flows. |
| **C — Numeric** | Store money as integer minor units or `DECIMAL`/`BigDecimal`/`Decimal` — never binary floating point. One rounding rule, applied in one place. Enforce `min` and `max` on every quantity **server-side**, matching validation width to storage width. Reject amounts more precise than the currency's minor unit; bind the currency at order creation, not at charge time. |
| **D — State machine** | Declare the machine explicitly — a transition table, not scattered `if` statements — and route every mutation through one guard. Persist a transition audit log. Make terminal actions (refund, cancel, close) idempotent so a replay returns the original result. |
| **E — Client-enforced** | Treat the client as untrusted input entirely: every `min`, `max`, `maxlength`, `pattern`, `required`, `disabled` and `readonly` needs a server-side twin, and enum values come from a server-side allow-list. Never render a price, discount, role or tier into a form field and accept it back. |

### The state-machine guard, concretely

```php
<?php
// SECURE: one transition table, one guard, no per-handler drift.
final class OrderStateMachine
{
    private const TRANSITIONS = [
        'PENDING'   => ['PAID', 'CANCELLED'],
        'PAID'      => ['SHIPPED', 'CANCELLED'],
        'SHIPPED'   => ['DELIVERED'],
        'DELIVERED' => [],
        'CANCELLED' => ['REFUNDED'],
        'REFUNDED'  => [],
    ];

    public function transition(Order $order, string $to, int $actorId): void
    {
        $from = $order->status;

        if (!in_array($to, self::TRANSITIONS[$from] ?? [], true)) {
            // Reject AND record - an illegal transition attempt is a security event.
            $this->audit->illegalTransition($order->id, $from, $to, $actorId);
            throw new IllegalTransitionException("$from -> $to is not permitted");
        }

        // The current state is in the WHERE clause, so a concurrent duplicate
        // cannot also win. See Limit-Overrun-Races.
        $stmt = $this->db->prepare('UPDATE orders SET status = ?
                                     WHERE id = ? AND status = ?');
        $stmt->execute([$to, $order->id, $from]);

        if ($stmt->rowCount() !== 1) { throw new ConcurrentModificationException(); }

        $this->audit->transition($order->id, $from, $to, $actorId);
    }
}
```

That single method closes Family D and, because the current state is in the `WHERE` clause, closes the concurrency variant at the same time.

### Process fixes

Threat-model the **domain**, not just the code: ask "what is the worst thing a user could do while breaking no rule the code enforces?" during design, when the answer is cheap. Make the rule ledger a **deliverable** — a written list of rules naming the enforcement point for each is both the artefact that prevents this class and the test plan, and every rule deserves a test asserting the *illegal* action is rejected. Logic flaws never surface in a sink-based review pass because there is no sink; see [[Source-Code-Review-Methodology]] and [[Framework-Specific-Review]] for adding a state-and-invariant pass. And plan the data cleanup as part of the fix — patching stops new abuse, it does not reverse committed damage.

---

## References

- [PortSwigger Web Security Academy — Business logic vulnerabilities](https://portswigger.net/web-security/logic-flaws)
- [OWASP WSTG — 4.10 Business Logic Testing (index, WSTG-BUSL-01 through -10)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/)
- [OWASP WSTG — 4.10.10 Test Payment Functionality (WSTG-BUSL-10, v5.0-dev)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/10-Test-Payment-Functionality)
- [CWE-840 — Business Logic Errors](https://cwe.mitre.org/data/definitions/840.html)
- [CWE-841 — Improper Enforcement of Behavioral Workflow](https://cwe.mitre.org/data/definitions/841.html)
- [CWE-602 — Client-Side Enforcement of Server-Side Security](https://cwe.mitre.org/data/definitions/602.html)
- [CWE-472 — External Control of Assumed-Immutable Web Parameter](https://cwe.mitre.org/data/definitions/472.html)
- [CWE-190 — Integer Overflow or Wraparound](https://cwe.mitre.org/data/definitions/190.html)
- [CWE-1339 — Insufficient Precision or Accuracy of a Real Number](https://cwe.mitre.org/data/definitions/1339.html)
- [IEEE 754-2019 — Standard for Floating-Point Arithmetic](https://standards.ieee.org/ieee/754/6210/)

---

## Related

- [[Business-Logic-Vulnerabilities]] — the introductory overview of logic flaws, currently filed under Access Control Testing; read it first, then use this note as the working method.
- [[Race-Conditions-and-TOCTOU]] — the timing dimension that cuts across all five families.
- [[Trust-Boundary-Confusion]] — Family A in depth: round-tripped values, mass assignment, unbound signed blobs, provenance headers and forged callbacks.
- [[Flow-Order-Bypass]] — Family B in depth: skip, repeat, resume and interleave, plus the stale-validation shape.
- [[Numeric-and-Currency-Abuse]] — Family C in depth: sign, magnitude, precision and rounding, currency confusion and cross-layer coercion.
- [[Client-Enforced-Constraint-Bypass]] — Family E in depth: HTML constraints, `disabled` versus `readonly`, unrendered options and SPA route guards.
- [[Coupon-and-Discount-Stacking]] — the promotions instance where Families B, C and E meet a single, very profitable rule surface.
- [[Mass-Action-Abuse]] — the volume dimension: one request performing what the model assumed was many.
- [[Limit-Overrun-Races]] — the "only once / at most N" rules defeated by concurrency rather than by content.
- [[Multi-step-process-with-no-access-control-on-one-step]] — the flow-order family where the missing check is an authorisation check.
- [[Access-Control-Vulnerabilities-in-Web-Applications]] — the boundary between a logic flaw and a broken-access-control finding.
- [[Insecure-Direct-Object-References(IDOR)]] — the identity half of trust-boundary errors.
- [[Identify-Application-Entry-Points]] — mapping the real attack surface before building the rule ledger.
- [[Source-Code-Review-Methodology]] — reviewing for state and invariant errors alongside the taint pass.
- [[Framework-Specific-Review]] — framework conventions that create mass-assignment and flow-state defaults.
- [[Burp-Repeater]] — replaying flow steps out of order and repeating a single step.
