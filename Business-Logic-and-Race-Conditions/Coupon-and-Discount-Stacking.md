# Coupon and Discount Stacking

A promotions engine is a dense pile of business rules — used once, per customer, new customers only, minimum spend, not combinable, expires Friday — implemented by people under marketing deadlines, and almost every one of those rules can be negated by a request the application considers entirely legitimate.

> [!warning] Authorised use only
> Every probe here redeems a real code against a real promotion budget, and a successful stack produces a real order at a real discount. Codes are frequently a shared, finite pool: exhausting one during a test can cost the client money and break a live campaign. Test only with written authorisation, prefer staging, ask for a dedicated test code rather than burning a production one, prove each finding with a single redemption rather than a demonstration at volume, and agree how the orders and redemptions you create will be voided.

---

## Overview

Discounting is where the largest number of business rules meet the smallest amount of engineering scrutiny. The result is a rule surface with far more dimensions than the code usually models:

| Dimension | The rule as marketing states it | The question for the tester |
| --- | --- | --- |
| **Uses per code** | "Limited to the first 500 customers" | Is there a counter, and is it atomic? |
| **Uses per customer** | "One per customer" | Keyed on what — account, email, card, device, nothing? |
| **Uses per order** | "One code per order" | Can two codes be applied? Can one be applied twice? |
| **Combinability** | "Cannot be combined with other offers" | Is there a matrix, or just a hope? |
| **Eligibility** | "New customers only", "orders over £50" | Checked when — at apply, or at commit? |
| **Scope** | "Selected lines only" | Applied to the eligible line, or the whole basket? |
| **Validity window** | "Ends Friday" | Checked at apply, at commit, or both? |
| **Magnitude** | "20% off" | Is there a cap? Can the total go below zero? |

Six attack shapes cover the space: **reuse** the same code, **stack** several codes, **stack a code with a non-code discount**, **defeat the eligibility check**, **exploit the order of operations**, and **race the counter**. The last one is a timing problem rather than a logic problem, it accounts for a large share of real findings, and it is fully covered in [[Limit-Overrun-Races]] — the redemption counter is that note's canonical example. **This note owns the other five**, and the boundary is worth keeping sharp: if your five sequential attempts are rejected and twenty concurrent ones succeed, you are reading the wrong note.

---

## How It Works

### Where "once" actually lives

The strength of a single-use rule is entirely determined by where the state sits, and there are four common answers of very different quality:

| Enforcement | Shape | How it fails |
| --- | --- | --- |
| Boolean on the coupon row | `UPDATE coupon SET redeemed = 1` | Global rather than per-user; racy; reset by a cancelled order |
| Counter on the coupon row | `uses = uses + 1` with a check | Read-then-write; see [[Limit-Overrun-Races]] |
| Join table, no constraint | `INSERT INTO coupon_redemption (coupon_id, user_id)` | Two rows insert happily — the rule is in the code, not the schema |
| Join table with `UNIQUE (coupon_id, user_id)` | The database arbitrates | Correct — but only as strong as the identity in `user_id` |

That last caveat is where most of the sequential (non-race) findings live. A `UNIQUE (coupon_id, user_id)` constraint is perfect enforcement of "once per account" and no enforcement at all of "once per person", and self-service registration makes accounts free.

### Reuse: normalisation, identity and lifecycle

**Normalisation.** The lookup and the uniqueness check must agree on what "the same code" means, and frequently they do not. If the lookup is case-insensitive (`WHERE UPPER(code) = UPPER(?)`) while the redemption record stores the string as typed, then `PROMO10`, `promo10` and `Promo10` are one code to the lookup and three to the constraint. Variants worth sweeping: case, leading and trailing whitespace, internal whitespace, a trailing newline, Unicode confusables, full-width characters (`ＰＲＯＭＯ１０`), and combining characters that normalise away under NFKC. The tell is a code that is accepted in a form the marketing material never printed.

**Identity.** "Once per customer" is only as strong as the definition of customer. Test a second account with a different email, the same email with a `+tag` suffix (most providers deliver `user+1@example.com` to `user@example.com`), a dotted Gmail variant, a guest checkout with no account at all, and — where the application binds redemption to a device or a card — a different browser profile or a second card.

**Lifecycle.** The redemption record has a lifecycle of its own, and its edges are rarely tested. Apply a code and then abandon the cart: is it released? Apply it, complete the order, then cancel or refund the order: is the redemption released, and if so is it released *back to you* even though the goods shipped? Apply it, then remove it from the cart and re-apply: does the remove path decrement a counter that the apply path incremented, and can you loop that? A remove/re-apply loop that decrements a global counter without decrementing your personal one is a small, reliable, and very common finding.

### Stacking: three distinct mechanisms

**Multiple codes in one request.** The parameter shape decides whether this is even possible, and every serialiser handles duplicates differently:

```http
coupon=PROMO10&coupon=PROMO20
```

PHP keeps the *last* value unless the parameter is named `coupon[]`, in which case it builds an array; Node's `qs` builds an array from repeated keys by default; ASP.NET joins them with a comma; Java's `getParameter` returns the first while `getParameterValues` returns all. An application whose handler calls `getParameterValues` and loops, or which receives `{"coupons":["PROMO10","PROMO20"]}` from its own mobile client, will apply both regardless of what the web form allows. Test the array form (`coupon[]=A&coupon[]=B`, `{"coupon":["A","B"]}`) even when the web UI has a single text box — the API is usually shared with a mobile app that has different affordances.

**Sequential application.** The single-box UI applies one code, then the next replaces it. Whether it *replaces* or *adds* is a server-side question: apply `PROMO10`, read the cart, apply `PROMO20`, read the cart again. Two discount lines is the finding. The intermediate case — the second replaces the first, but a third request re-applies the first — means the replacement is in the UI's request sequence rather than in the server's model.

**Code plus non-code discount.** The rule "not combinable with other offers" almost always means "not combinable with other *coupon codes*", because the code that enforces it lives in the coupon module. The other discount mechanisms are usually somewhere else entirely: an automatic site-wide sale, a loyalty tier percentage, a volume break, a referral credit, store credit, a gift-card balance, an employee discount, a bundle price, free shipping. Each pair is a separate test, and the combinability matrix that would prevent it is exactly the artefact nobody wrote.

### Order of operations and the missing floor

Once two discounts apply, *how* they compose is the second finding. A 20% code and a 30% sale can be applied as `price × 0.8 × 0.7` (44% off) or `price × (1 − 0.5)` (50% off) or, in the pathological case, each applied to the original price and both subtracted (`price − 0.2p − 0.3p`, also 50%). Where the application lets you influence the order — by which code you apply first, which endpoint recalculates the basket, or whether shipping is chosen before or after the code — pick the arrangement that favours you, and check whether it is stable across a reload.

The other half is the **floor**. Fixed-amount codes need one and rarely have one:

- A `£20 off` code on a `£15` basket. Does the total become `−£5`, `£0`, or is it clamped at the basket value?
- If it becomes `−£5`, does the difference become store credit, come off the shipping, or produce a refund?
- Two `£20 off` codes on a `£30` basket, if stacking works at all.
- A percentage code with no cap on a very large basket, where the marketing intent was "up to £50 off".

A negative total is the crossover into [[Numeric-and-Currency-Abuse]]; the mechanism there is a negative quantity, here it is an oversized discount, and the missing control is the same missing lower bound.

### Eligibility, and why it is usually a stale-validation bug

Minimum spend, new-customer-only, product scope and validity window are all checked *at apply time*, and the interesting question is whether they are re-checked at commit:

```php
<?php
// VULNERABLE: eligibility is evaluated once and the decision is stored.
public function applyCoupon(Cart $cart, string $code): void
{
    $coupon = $this->coupons->findByCode($code);

    if ($cart->subtotal() < $coupon->minimumSpend) {      // <-- checked here
        throw new IneligibleException();
    }
    if ($coupon->expiresAt < new DateTimeImmutable()) {
        throw new ExpiredException();
    }

    $cart->addDiscount($coupon->code, $coupon->amountFor($cart));   // decision stored
}

// ...and the checkout never asks again.
public function confirm(Cart $cart): Order
{
    return $this->orders->createFromCart($cart);         // discount carried over verbatim
}
```

Three attacks fall straight out: add items to clear the minimum spend, apply the code, then remove the items; apply a code just before it expires and complete the order a week later; apply a product-scoped code with the eligible product in the basket and then remove that product. Each is three ordinary requests in the ordinary order — the general shape is [[Flow-Order-Bypass]], and this is its highest-value instance because the money is immediate and the reproduction is trivial.

The "new customers only" rule deserves its own mention because it is enforced against an identity the attacker creates. If the check is "this email has no prior orders", every fresh email is a new customer; if it is "this card has no prior orders", the bar is higher but still low; if it is "this address has no prior orders", it is annoying to bypass and also blocks legitimate households.

### Referral and affiliate self-dealing

Referral credit is a coupon whose issuance the attacker controls. The rules that ought to exist — a referee must be genuinely new, must complete a qualifying purchase, must not be the referrer — are frequently absent or checked only on the email address. Self-referral loops (refer yourself with a second account, both sides receive credit, repeat), referral credit that survives a refunded qualifying order, and affiliate attribution overwritten by a self-owned tracking parameter at the last click are all the same family and all produce direct payouts.

### The race dimension, in one paragraph

Every limit in the table at the top of this note — uses per code, per customer, per order — is a `check the counter, then increment it` pair, and concurrent requests all pass the same check against the same unchanged value. This is the canonical worked example in [[Limit-Overrun-Races]], including the session-lock and idempotency diagnostics that tell you whether a burst will even overlap, and the atomic-`UPDATE` fix. **Establish the sequential behaviour first**: if a code can simply be applied twice in a row, you have a cheaper, more reliable finding and a burst adds nothing but risk.

---

## Finding It

### Step 1 — Build the promotions rule ledger

Read the terms and conditions, the promotional emails, the campaign landing pages and the help centre. These state the rules in plain English, which is exactly what you need and exactly what the code may not implement. Every sentence containing *only, one, per, must, at least, cannot be combined, ends, excludes* is a row:

| # | Rule as stated | Where enforced? | Negation to test |
| --- | --- | --- | --- |
| 1 | One use per customer | Unknown | Apply twice; second account; `+tag` email; guest checkout |
| 2 | Cannot be combined with other offers | Unknown | Two codes; code plus sale; code plus loyalty; code plus gift card |
| 3 | Minimum spend £50 | Client (`disabled` button) | Apply at £51, remove items to £12, confirm |
| 4 | New customers only | Unknown | Fresh email; same card; same address |
| 5 | Ends 31 August | Unknown | Apply on the 31st, confirm on 3 September |
| 6 | 20% off, max £50 | Unknown | £1 000 basket — is the cap applied? |

### Step 2 — Find the codes

Codes are rarely secret and frequently low-entropy.

```bash
# Codes hard-coded or listed in the front-end bundle.
curl -sS https://target.example.com/static/app.js \
  | grep -oiE '"[A-Z0-9]{4,12}"' | sort -u | head -50

# The promotion object the API returns often carries more than the UI renders.
curl -sS -H 'Cookie: session=REDACTED' \
     https://target.example.com/api/promotions | jq .
```

Public coupon-aggregator sites, the client's own social accounts, expired newsletter archives and the Wayback Machine are all legitimate sources for a scoped engagement. Pattern-guessing works too — `SAVE10`, `WELCOME20`, `SUMMER25`, `FREESHIP`, seasonal and year-suffixed variants.

> [!caution] Brute-forcing a coupon endpoint is a destructive test
> A code space small enough to enumerate is a real finding ([[Weak-Randomness-and-Token-Prediction]] covers the entropy argument), but the enumeration itself hammers a live promotions service and may consume single-use codes as it discovers them. Get it explicitly in scope, keep the rate low, and stop at the first valid code rather than mapping the whole space. If the endpoint has no rate limit at all, report *that* — see [[Rate-limiting]] — rather than proving it exhaustively.

```bash
# Low and slow, and only with explicit authorisation for enumeration.
ffuf -u https://target.example.com/api/cart/coupon -X POST \
     -H 'Content-Type: application/json' -H 'Cookie: session=REDACTED' \
     -d '{"cart_id":"CART-8812","coupon":"FUZZ"}' \
     -w /tmp/codes.txt -mc all -fr 'not a valid code' -rate 2 -t 1
```

### Step 3 — Find the parameters the UI does not send

```bash
arjun -u https://target.example.com/api/cart/coupon -m JSON \
      --headers "Cookie: session=REDACTED" -t 5 --stable -oT /tmp/coupon-params.txt
```

A `discount_amount`, `discount_percent`, `override`, `manual_discount` or `staff_discount` parameter that the endpoint honours is a [[Trust-Boundary-Confusion]] finding rather than a stacking one, and it is usually worth more.

### Step 4 — Run the matrix

For a single code, in this order — each is cheap, and each rules out a whole branch:

1. Apply it twice sequentially in one cart.
2. Apply it in a second cart on the same account.
3. Apply it on a second account, then on a guest checkout.
4. Apply it in a case or whitespace variant the marketing never printed.
5. Apply it, remove it, re-apply it, and watch any visible counter.
6. Apply it, complete the order, cancel the order, then apply it again.
7. Apply it with a second code, in both orders, and as an array parameter.
8. Apply it alongside every non-code discount the site offers.
9. Apply it while eligible, then destroy the eligibility, then confirm.
10. Only then consider the concurrent case — [[Limit-Overrun-Races]].

Read the **cart total** after each step, not the response body. Promotions engines routinely return `{"applied": true}` for an operation that changed nothing, and `{"error": "already used"}` for one that stacked anyway.

---

## Exploitation

### Sequential reuse

```http
POST /api/cart/coupon HTTP/2
Host: target.example.com
Cookie: session=REDACTED
Content-Type: application/json
Content-Length: 45

{"cart_id":"CART-8812","coupon":"PROMO10"}
```

```http
HTTP/2 200
Content-Type: application/json

{"subtotal":"200.00","discounts":[{"code":"PROMO10","amount":"-20.00"}],"total":"180.00"}
```

Send the identical request again and read the cart, not the response:

```http
HTTP/2 200
Content-Type: application/json

{"subtotal":"200.00","discounts":[{"code":"PROMO10","amount":"-20.00"},
{"code":"PROMO10","amount":"-18.00"}],"total":"162.00"}
```

Note the second discount is `−18.00`, not `−20.00`: the percentage is compounding against the already-discounted total. That detail matters in the report — it tells the developer the discount is applied as a transformation of the running total rather than as a line against the subtotal, which is a second bug alongside the reuse.

### Normalisation reuse

```http
POST /api/cart/coupon HTTP/2
Host: target.example.com
Cookie: session=REDACTED
Content-Type: application/json
Content-Length: 45

{"cart_id":"CART-8812","coupon":"promo10"}
```

If the first application of `PROMO10` was recorded and this one is accepted as a *new* redemption, the lookup normalises and the uniqueness check does not. Continue through ` PROMO10`, `PROMO10 `, `PROMO10\n`, `PROMO１０` (full-width digits) and `ＰＲＯＭＯ10`, stopping at the first that produces a second discount line — a single confirmed variant is the finding, and sweeping the whole space just consumes redemptions.

### Stacking via a repeated or array parameter

```http
POST /api/cart/coupon HTTP/2
Host: target.example.com
Cookie: session=REDACTED
Content-Type: application/json
Content-Length: 60

{"cart_id":"CART-8812","coupon":["PROMO10","PROMO20"]}
```

And the form-encoded equivalents, which exercise different parser paths:

```http
POST /cart/coupon HTTP/2
Host: target.example.com
Cookie: session=REDACTED
Content-Type: application/x-www-form-urlencoded
Content-Length: 51

cart_id=CART-8812&coupon=PROMO10&coupon=PROMO20
```

```http
POST /cart/coupon HTTP/2
Host: target.example.com
Cookie: session=REDACTED
Content-Type: application/x-www-form-urlencoded
Content-Length: 55

cart_id=CART-8812&coupon[]=PROMO10&coupon[]=PROMO20
```

Three requests, three parser behaviours, one of which may bypass a "one code per cart" check written against the singular field.

### Defeating a minimum spend

```text
1. POST /api/cart/add     {"sku":"LAPTOP-14","quantity":1}   -> subtotal 899.00
2. POST /api/cart/coupon  {"coupon":"OVER50"}                -> accepted, -50.00
3. POST /api/cart/remove  {"sku":"LAPTOP-14"}                -> subtotal 0.00
4. POST /api/cart/add     {"sku":"CABLE-01","quantity":1}    -> subtotal 5.00
5. GET  /api/cart                                            -> total ?
```

```http
HTTP/2 200
Content-Type: application/json

{"subtotal":"5.00","discounts":[{"code":"OVER50","amount":"-50.00"}],"total":"-45.00"}
```

A negative total. The next question — and the difference between a Medium and a Critical — is what the confirm step does with it: refuse, clamp to zero, skip payment, or issue store credit for the difference. Take it one step further only if the scope allows, and record the order state as evidence either way.

### Stacking a code with a non-code discount

```text
1. Add a product already reduced in the site-wide sale (30% off).
2. POST /api/cart/coupon  {"coupon":"EXTRA20"}
3. Read the cart: is the total 0.8 x 0.7 x price, or 0.5 x price?
4. Add loyalty-tier discount, store credit and free-shipping threshold, one at a time.
```

Record each combination and its arithmetic in a small table — that table *is* the finding, because "cannot be combined with other offers" is one sentence and the evidence needs to show which specific pairs the code fails to exclude.

### Referral self-dealing

```text
1. Account A generates a referral link: /r/ABC123
2. Account B (fresh email, same person) registers through it.
3. B places the smallest qualifying order.
4. Both A and B receive credit.
5. B cancels or refunds the qualifying order.
6. Does either credit survive?
```

Step 6 is the one that usually pays. Referral credit issued on order placement and never reversed on refund is a self-funding loop, and it is invisible to the promotions team because the credit and the refund are in different systems.

---

## Impact

| Aspect | Detail |
| --- | --- |
| Financial | Direct and often the largest single-issue loss in a commerce assessment: unbounded discounting, negative totals, self-issued store credit and referral payouts |
| Scale | Unusually high — coupon abuse is shared on aggregator sites and social media within hours, so exploitation is rarely limited to the person who found it |
| Integrity | Redemption records that contradict the promotion's own terms; margin data that no longer reflects reality |
| Reputation and legal | Honouring or revoking mass-abused orders are both bad outcomes; the revocation is the one customers post about |
| Severity range | Low (a 5% code reusable once more than intended) to Critical (arbitrary discount, negative totals convertible to credit) |
| Primary CWEs | [CWE-841](https://cwe.mitre.org/data/definitions/841.html), [CWE-799](https://cwe.mitre.org/data/definitions/799.html), [CWE-472](https://cwe.mitre.org/data/definitions/472.html), [CWE-367](https://cwe.mitre.org/data/definitions/367.html) for the race variant |
| OWASP WSTG | WSTG-BUSL-05 (number of times a function can be used), WSTG-BUSL-01, WSTG-BUSL-10 (v5.0-dev) |

> [!note] Quantify it
> A promotions finding is one of the few where the client can compute the loss exactly. Give them the inputs: the discount achievable per order, the number of accounts one person can create per hour, and whether the code is publicly discoverable. "A publicly-listed code can be stacked to 60% off, on unlimited fresh accounts, with three requests per order" is a number their finance team can turn into a decision.

---

## Detection

> [!important] Detection here is a finance and analytics problem
> Every request in this note is one the promotions engine documents, with a code the marketing team published, from an account the application invited the user to create. There is no payload to match, no rate to trip and no header to flag. **The signal is in the margin, not in the logs.** In practice the promotions abuse in most organisations is discovered by a finance analyst investigating an unexpected discount line in a monthly report, weeks later — which is precisely why the detection below has to be built deliberately and reviewed hourly rather than monthly.

### Business metrics — the primary control

- **Discount as a percentage of gross merchandise value, per hour, per campaign.** This is the single highest-value metric in the whole class. Set a threshold per campaign at the maximum the promotion is *designed* to give and alert on any excursion; a stacking bug crosses it immediately, and a slow leak crosses it eventually.
- **Distribution of discount percentage per order.** The mean is useless and the tail is the finding: any order discounted by more than the largest single active promotion has, by definition, stacked something.
- **Orders below cost of goods**, and orders with a total at or below zero, as an explicit series with an alert threshold of *any*.
- **Redemptions per code against the code's allowance**, refreshed continuously rather than at campaign end.
- **Redemptions per customer, per email domain, per payment card, per shipping address, per device.** The account is the weakest identity in the set; the card and the address are the strongest, and clustering on those exposes the multi-account bypass that no per-account rule can see.
- **New-account registrations correlated with redemptions of a new-customer code** — a spike in accounts whose first and only action is a discounted order is the fingerprint of the whole family.
- **Referral credit issued versus qualifying orders that survived the refund window.**

### Data-integrity assertions

```sql
-- Codes redeemed more often than allowed, and codes redeemed more than once per customer.
SELECT c.code, c.max_redemptions, COUNT(r.id) AS actual
  FROM coupon c JOIN coupon_redemption r ON r.coupon_id = c.id
 GROUP BY c.code, c.max_redemptions
HAVING COUNT(r.id) > c.max_redemptions;

SELECT coupon_id, user_id, COUNT(*) AS times
  FROM coupon_redemption GROUP BY coupon_id, user_id HAVING COUNT(*) > 1;

-- The same code applied twice within one order: the stacking signature.
SELECT order_id, code, COUNT(*) FROM order_discount
 GROUP BY order_id, code HAVING COUNT(*) > 1;

-- Orders carrying a combination the combinability matrix forbids.
SELECT d1.order_id, d1.code AS a, d2.code AS b
  FROM order_discount d1
  JOIN order_discount d2 ON d2.order_id = d1.order_id AND d2.code > d1.code
  JOIN coupon_exclusion x ON x.code_a = d1.code AND x.code_b = d2.code;

-- Discounts that exceed the order they applied to, or the promotion's own cap.
SELECT o.id, o.subtotal, SUM(d.amount) AS discount
  FROM orders o JOIN order_discount d ON d.order_id = o.id
 GROUP BY o.id, o.subtotal
HAVING SUM(ABS(d.amount)) > o.subtotal;

-- Redemptions whose order no longer meets the eligibility that allowed them.
SELECT r.id, r.order_id, o.subtotal, c.minimum_spend
  FROM coupon_redemption r
  JOIN orders o ON o.id = r.order_id
  JOIN coupon c ON c.id = r.coupon_id
 WHERE o.subtotal < c.minimum_spend;
```

That last query is the stale-validation detector, and it is the one most likely to return rows on a system nobody has tested.

### Application-level signals

Log every **rejected** redemption with the code, the reason and the actor — a single account trying eight case variants of one code in ten seconds is the normalisation probe, and it is one of the few request-shaped signals available. Log every applied discount with the *rule* that authorised it, not just the amount, so a discount with no rule behind it is queryable. Alert on `UNIQUE` constraint violations on the redemption table: once the schema enforces the rule, a violation means the application tried to break it, and a burst of them is the race.

### What does not work

Rate limiting stops enumeration and does nothing about a three-request stack. A WAF sees a coupon code. Reviewing the promotions module in isolation misses every cross-module case — code plus loyalty, code plus store credit, code plus gift card — because each of those lives in a different module and the exclusion logic is in this one.

---

## Remediation

### 1. Make redemption a single atomic, constrained fact

The redemption is a row, the row is inserted in the same transaction as the discount it authorises, and the database enforces the limits:

```sql
CREATE TABLE coupon_redemption (
  id          BIGSERIAL PRIMARY KEY,
  coupon_id   BIGINT NOT NULL REFERENCES coupon(id),
  user_id     BIGINT NOT NULL REFERENCES users(id),
  order_id    BIGINT NOT NULL REFERENCES orders(id),
  amount      NUMERIC(12,2) NOT NULL CHECK (amount >= 0),
  redeemed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE coupon_redemption ADD CONSTRAINT uq_coupon_per_user  UNIQUE (coupon_id, user_id);
ALTER TABLE coupon_redemption ADD CONSTRAINT uq_coupon_per_order UNIQUE (coupon_id, order_id);
```

Enforce the global allowance with a conditional update whose affected-row count is the authority, never a read-then-write — the mechanism and its isolation-level caveats are in [[Limit-Overrun-Races]]:

```sql
UPDATE coupon SET uses = uses + 1
 WHERE id = :id AND uses < max_redemptions;   -- rowCount() must be 1
```

### 2. Normalise once, before both the lookup and the uniqueness check

One function: trim, collapse internal whitespace, apply Unicode NFKC, upper-case with an invariant (locale-independent) casing, and reject anything outside `[A-Z0-9-]`. Store the normalised form, look up the normalised form, and put the uniqueness constraint on the normalised form. Doing it in the lookup only is the bug.

### 3. Write the combinability matrix down and enforce it in one place

"Cannot be combined with other offers" needs to be data, not a sentence. A table of which promotion types may coexist, evaluated by a single engine that sees *every* discount — codes, automatic sales, loyalty tiers, volume breaks, referral credit, employee discounts, gift cards and store credit — because the failures are always at the seams between modules. One engine, one evaluation, one result.

### 4. Recompute the whole discount at commit

Never carry a discount decision from the cart into the order. At the moment the order is created, re-evaluate every applied promotion against the current basket: eligibility, minimum spend, product scope, validity window, per-user and per-code limits, and the combinability matrix. If any fails, remove that discount and tell the customer, rather than honouring a decision that is no longer true. This single change closes every eligibility bypass in this note, and it is the same principle as re-validating at commit in [[Flow-Order-Bypass]].

### 5. Floor and cap the arithmetic

The order total can never go below zero; a fixed-amount discount is clamped to the eligible subtotal; a percentage discount has an absolute cap where the promotion intends one; the total discount across all promotions has a maximum expressed as a percentage of subtotal. Assert all four at commit and enforce the non-negative total with a `CHECK` constraint so no future code path can violate it. See [[Numeric-and-Currency-Abuse]] for the arithmetic and rounding rules the discount calculation has to obey.

### 6. Strengthen the identity the limit is keyed to

Per-account limits are bypassed by making accounts. Where the promotion's value justifies it, key the limit on a stronger identity — payment instrument fingerprint, verified email or phone, shipping address — and accept that each is a trade-off against legitimate customers. State the trade-off explicitly with the business rather than pretending the account is a person.

### 7. Reverse redemptions when the order reverses

Cancellation and refund must release or void the redemption consistently, and "consistently" means a deliberate decision recorded in the design: released back to the pool but *not* back to that customer is usually the right answer. The same applies to referral credit, which should be issued only after the qualifying order clears the refund window.

### 8. Give codes enough entropy to resist guessing

Public campaign codes are meant to be memorable and that is fine — bound their blast radius with limits instead. Codes that represent individual value (single-use vouchers, gift cards, compensation credits) are bearer instruments and need cryptographically random identifiers, rate limiting on the redemption endpoint, and lockout after repeated failures. See [[Weak-Randomness-and-Token-Prediction]] and [[Rate-limiting]].

---

## References

- [OWASP WSTG — 4.10.5 Test Number of Times a Function Can Be Used Limits (WSTG-BUSL-05)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/05-Test_Number_of_Times_a_Function_Can_Be_Used_Limits)
- [OWASP WSTG — 4.10.1 Test Business Logic Data Validation (WSTG-BUSL-01)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/01-Test_Business_Logic_Data_Validation)
- [OWASP WSTG — 4.10.10 Test Payment Functionality (WSTG-BUSL-10, v5.0-dev)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/10-Test-Payment-Functionality)
- [PortSwigger Web Security Academy — Business logic vulnerabilities](https://portswigger.net/web-security/logic-flaws)
- [PortSwigger Web Security Academy — Race conditions: limit overrun](https://portswigger.net/web-security/race-conditions)
- [CWE-841 — Improper Enforcement of Behavioral Workflow](https://cwe.mitre.org/data/definitions/841.html)
- [CWE-799 — Improper Control of Interaction Frequency](https://cwe.mitre.org/data/definitions/799.html)
- [CWE-367 — Time-of-check Time-of-use (TOCTOU) Race Condition](https://cwe.mitre.org/data/definitions/367.html)
- [Unicode Standard Annex #15 — Unicode Normalization Forms (NFKC)](https://unicode.org/reports/tr15/)
- [PostgreSQL documentation — Constraints (`UNIQUE`, `CHECK`)](https://www.postgresql.org/docs/current/ddl-constraints.html)

---

## Related

- [[Limit-Overrun-Races]] — the concurrency dimension of every limit in this note: the redemption counter is that note's worked example, with the session-lock diagnostics and the atomic-update fix.
- [[Business-Logic-Flaw-Taxonomy]] — where promotions abuse sits among the five families, and the rule-ledger method used in Finding It.
- [[Flow-Order-Bypass]] — the stale-validation shape behind every minimum-spend and expiry bypass here.
- [[Numeric-and-Currency-Abuse]] — the discount arithmetic: rounding order, compounding, and the missing floor that produces a negative total.
- [[Trust-Boundary-Confusion]] — when the discount *amount* itself is round-tripped through the client, rather than derived from a code.
- [[Client-Enforced-Constraint-Bypass]] — the "apply" button disabled below the minimum spend, and nothing else enforcing it.
- [[Mass-Action-Abuse]] — applying one code across many orders, or many codes in one request, through a batch endpoint.
- [[Weak-Randomness-and-Token-Prediction]] — the entropy argument for voucher and gift-card codes that carry value.
- [[Rate-limiting]] — the control that bounds code enumeration, and the reasons it does nothing about stacking.
- [[Business-Logic-Vulnerabilities]] — the introductory overview, which uses coupon reuse as its feature-abuse example.
