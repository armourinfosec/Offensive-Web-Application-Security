# Payment Functionality Testing

`WSTG-BUSL-10` is the payment-specific business-logic case: how the gateway is wired in, whether pricing survives the trip through the client and back, and whether the flow between placing an order and confirming payment can be skipped, replayed or run out of order.

> [!warning] Authorised use only
> Every technique below completes, cancels, or otherwise touches a real financial transaction against a real gateway. Zero- and negative-value transactions, price and currency substitution, and skipped-payment-step force-browsing all produce real orders. Test only with written authorisation, use the target's sandbox and published test card numbers wherever one exists, log every order created so it can be cancelled and refunded, and treat the third-party gateway itself as out of scope for anything beyond price/parameter tampering unless the engagement explicitly covers it — SQL injection or similar attacks against a payment provider's own infrastructure need separate, explicit approval.

---

## Overview

Payment functionality sits at the intersection of four things this course already treats separately, and this note is the one that covers the ground between them:

- **[[Coupon-and-Discount-Stacking]]** owns discount-code logic in depth — reuse, stacking, eligibility, referral self-dealing. This note covers discount codes only from the *payment-flow* angle (where they sit relative to price tampering and the checkout sequence) and links there for the mechanics.
- **[[Numeric-and-Currency-Abuse]]** owns the arithmetic — sign, magnitude, rounding, unit/currency confusion, cross-layer coercion — as a general property of any numeric field. This note applies that arithmetic specifically to price, quantity and currency fields inside a payment flow, and covers the parts unique to payment: gateway integration patterns, PCI scope, transaction fees, and the fields a gateway-side form carries that an application-side request does not.
- **[[Flow-Order-Bypass]]** owns multi-step-flow tampering generally. This note covers the payment-specific instances — skipping the payment step by force-browsing to a success handler, and altering the basket after a step that should have locked it.
- **[[Race-Conditions-and-TOCTOU]]** and **[[Limit-Overrun-Races]]** own concurrency. Payment flows are one of the highest-value race targets — WSTG's own BUSL-10 page spends a full section on it — so it's referenced here for completeness, but the Turbo Intruder mechanics live in those notes, not repeated here.

What's left, and what this note owns: **gateway integration architecture and its PCI DSS consequences**, **price tampering specifically at the gateway boundary** (as distinct from the application), **encrypted transaction details and secure-hash (HMAC) tampering**, **transaction-fee abuse**, **test-card leakage into production**, and **breaking the placement-to-confirmation flow** including skipping payment entirely.

---

## How It Works

### Four integration patterns, and why the pattern decides your PCI exposure

A merchant's checkout hands the browser off to a card processor in one of four common shapes:

| Pattern | How it works | Self-Assessment Questionnaire |
| --- | --- | --- |
| **Redirect** | Browser is sent to the gateway's own hosted page | SAQ A |
| **IFRAME** | Gateway's payment form is embedded in an iframe on the merchant's page | SAQ A |
| **Cross-domain POST** | An HTML form on the merchant's page does a cross-origin `POST` straight to the gateway | SAQ A-EP |
| **Backend API** | The merchant's own backend collects card details and calls the gateway's server-side API | SAQ D |

The card data never touches the merchant's own servers in the first two patterns, which is why they carry the lightest PCI DSS self-assessment questionnaire. WSTG's own page notes SAQ A runs to 22 requirements versus 329 for SAQ D — so a backend-API integration is not just a bigger attack surface, it is a materially heavier compliance obligation, and that gap is worth stating explicitly in a report: identifying which pattern is in use is itself part of the finding, before any tampering starts.

A common misunderstanding worth correcting in a report: PCI DSS scope is not "do you store card data" — it covers anything that **stores, processes, or transmits** cardholder data, and it is a contractual/industry standard enforced by the card brands and acquiring banks, not a law.

### Price and quantity tampering — two different trust boundaries

The ideal request carries only identifiers and quantities — `item_id=1&quantity=5` — and the server prices it. Two places to check for a broken version of that assumption:

**Application-side.** If a `price` field is present in the add-to-basket or checkout request at all, that is already a finding candidate: the client should never be trusted to state its own price. Confirm by tampering it, and test every item type separately since validation differs across product categories — a straightforward SKU and a configurable bundle are frequently validated by different code paths. Quantities deserve the same treatment as any other numeric field ([[Numeric-and-Currency-Abuse]] owns the general technique): decimals, negative values, and HTTP parameter pollution against the quantity parameter:

```http
POST /api/basket/add HTTP/2
Host: shop.example.com
Content-Type: application/x-www-form-urlencoded

item_id=1&quantity=5&quantity=4
```

Different frameworks resolve a duplicated parameter differently (first value, last value, or an array) — a mismatch between what the UI displays and what the server actually charges is the finding.

**Gateway-side.** This is the boundary specific to payment testing and easy to miss if you only test the application's own API. In a cross-domain-POST integration, the merchant's page renders a form whose hidden fields — typically `merchant_id`, `basket_id`, `item_id`, `item_quantity`, `item_total`, `shipping_total`, `basket_total`, `currency` — travel directly to the gateway; card details are collected by the gateway, not carried in this request. Because this form is rendered server-side but submitted client-side, it is tamperable exactly like any other client-controlled form: intercept and modify each price field independently. Gateways commonly reject a literal `0.00` total, so **`0.01` is more likely to succeed** than free; some gateways also accept a **negative** total, since negative values are how they process refunds internally — worth testing deliberately, not just avoiding. For an IFRAME integration, the equivalent surface is the iframe's own URL query string (e.g. `?merchant_id=123&basket_total=22.00`), which is just as editable as a form field.

### Encrypted transaction details and secure hashes

Gateways that don't trust a bare form submission protect it one of two ways, and each has a distinct testing approach:

**Public-key encryption** (PayPal's model is the WSTG-cited example). First, simply try submitting the request **unencrypted** — some gateways accept an insecure fallback unless explicitly configured not to. If not, the public key needed to build a valid encrypted request may be recoverable from application backups, directory-traversal-exposed paths, or — worth checking specifically — from the site's own TLS certificate, if the same key pair happens to be reused for both purposes:

```bash
echo -e '\0' | openssl s_client -connect shop.example.com:443 2>/dev/null | openssl x509 -pubkey -noout
```

**Secure hashes / HMAC** (Adyen's HMAC-SHA256 pattern is the WSTG-cited example; other gateways build a simpler concatenated hash). A representative construction:

```php
<?php
// Representative pattern only — verify the exact field order and algorithm
// against the specific gateway's own documentation before relying on this.
$secure_hash = md5($merchant_id . $transaction_id . $items . $total_value . $secret);
```

Test in this order: first, simply **remove the hash field** and see if the gateway still accepts the request — some implementations validate the hash's presence but not its correctness, or skip validation on a code path meant for testing. If the hash is enforced, note that every input to it except the shared secret is visible in the POST body, so a documented algorithm reduces the problem to recovering one secret — brute-forceable if it's short, and off-the-shelf storefront software sometimes ships a default secret in its configuration or source, recoverable the same way as the public key above (backups, exposed config, directory traversal). With the secret in hand, tamper the price fields and recompute a hash that validates.

### Currency substitution and time-delayed requests

Where a price field itself resists direct tampering because it's cross-checked server-side against a catalogue, try changing the **currency** instead — submitting `10 USD` against a price the server validated as `10` in a currency worth more, such as GBP, produces a real discount if the server doesn't bind the amount to a specific currency.

Where prices move over time — currency exchange, precious metals, cryptocurrency — a proxy that can hold a request open is a direct tool: check the quoted price, initiate a purchase, **freeze the confirmation request in an intercepting proxy**, wait, and release it only if the market moved in your favour, dropping it otherwise. Cryptocurrency's volatility makes it a particularly exploitable instance of this pattern if the quote isn't re-validated at commit. [[Process-Timing-Attacks]] (`WSTG-BUSL-04`) is the general case this instantiates — a decision (the quoted price) made at one time and trusted at a later one without re-validation.

### Discount codes in the payment context

[[Coupon-and-Discount-Stacking]] is the full treatment of guessability, stacking, reuse and referral abuse. The payment-specific angle is *where in the flow* a code interacts with price tampering: applying a code, then removing the qualifying items to defeat a minimum-spend check; applying a code against a price that's then tampered downstream at the gateway boundary above, so the two bypasses compound rather than being mutually exclusive; and simple wildcard/injection probes (`%`, `*`) against the redemption field alongside the standard SQL-injection sweep.

### Breaking the placement-to-confirmation flow

Two failure modes, both instances of [[Flow-Order-Bypass]] applied specifically to checkout:

**Out-of-sequence steps.** Changing the shipping address after billing has been calculated to move to a cheaper shipping zone; removing basket items after shipping/discount eligibility was determined, to dodge a minimum-order threshold that was only checked once; altering the basket after a discount code was applied, or after checkout is nominally complete.

**Skipping payment entirely.** In a redirect-style integration, the user's browser lands back on the merchant's own `success.php` (or equivalent) after the gateway completes the charge. If the merchant's handler does not independently verify the gateway's result — a server-to-server callback, a signed token, a status query back to the gateway API — and instead trusts that arriving at the success URL means payment succeeded, force-browsing directly to it (supplying a plausible transaction/order ID if the handler expects one) marks the order paid with no charge ever occurring. The same weak verification often allows the success handler to be hit **repeatedly** for the same order, worth testing as a separate finding from the skip itself.

### Transaction fees

Where a payment feature accepts an arbitrary amount — donations are the common case — a processing fee that's a small fixed charge plus a percentage means a sufficiently tiny payment costs the merchant more to process than it collects. Rare on ordinary e-commerce checkouts with fixed-price items, but worth a quick check on any "pay what you want" or donation field for a sensible enforced minimum.

### Test payment cards reaching production

Gateways publish test card numbers that should only be accepted in a sandbox environment; on a misconfigured live integration they may still be accepted. Checking published test-card lists for Adyen, Global Payments and Stripe against the live checkout is a fast, low-risk probe worth including in every payment-flow assessment.

### Multi-input and bulk payments

Where a single request can carry several line items or several payment legs, check whether the server validates the **total** while trusting the **individual entries** — a bulk-payment request totalling a positive $1 built from a $5 entry and a -$4 entry can result in $1 actually paid while $5 is credited to the account, if the receiving side only reconciles against the total rather than validating every entry independently.

### Race conditions — pointer only

WSTG's own BUSL-10 page devotes real space to concurrent requests against payment endpoints: racing `POST /confirm-payment` for a single order, flooding a gateway callback handler in parallel to trigger duplicate fulfilment, and spending a full balance via concurrent debits. That is the concurrency case, not the sequential-logic case this note covers — see [[Race-Conditions-and-TOCTOU]] for the detection method (single request vs. twenty concurrent) and [[Limit-Overrun-Races]] for the atomic-`UPDATE`/idempotency-key remediation, both of which apply directly to a payment confirmation endpoint.

---

## Finding It

1. **Identify the gateway integration pattern first** (redirect / IFRAME / cross-domain POST / backend API) — it determines which of the sections above are even reachable, and it's a compliance-relevant finding in its own right for anything other than redirect or IFRAME.
2. **Capture one complete legitimate transaction end to end**, recording every request in order, exactly as in [[Flow-Order-Bypass]]'s Stage 1 — this is the baseline every tampering test is a variation of.
3. **Separate the application-side request from the gateway-side request** and test both independently for price/quantity tampering; they are frequently validated by different code with different rigor.
4. **Look specifically for a hidden-field payment form or an iframe URL** carrying price data — this is the surface most testers skip because it isn't part of the application's own API.
5. **Check for a hash or signature field** on any gateway-bound request, and test its absence before its correctness.
6. **Attempt to reach the success handler without a completed payment**, and attempt to reach it twice for one order.

---

## Impact

- **Direct financial loss** — goods or services obtained for less than intended cost, for free, or at a negative price processed as a credit.
- **Regulatory and contractual exposure** — a broken PCI DSS boundary (especially in a backend-API integration that was never scoped as SAQ D) is a compliance finding independent of whether it was actively exploited.
- **Fraud at scale**, where a single tamperable field (a hidden form value, an unvalidated hash) can be automated across many orders rather than exploited once.
- **Reputational and regulatory damage** compounding the direct loss, particularly where card or gateway-adjacent data is mishandled.

---

## Detection

- **Reconcile the application's own order ledger against the gateway's transaction records nightly** — an order marked `PAID` in the application with no matching successful charge at the gateway is the direct signature of a skipped-payment-step exploit.
- **Alert on `0.01` and negative-value transactions** as a class, rather than filtering them as noise — both are disproportionately likely to be probing traffic rather than genuine purchases.
- **Log every hidden-field payment/gateway request server-side before redirect**, so the values actually sent can be compared against what the application computed, not just what the client displayed.
- **Flag repeated hits to a success/confirmation handler for the same order ID.**
- **Watch for hash-validation failures being silently accepted** — if a gateway integration logs "hash invalid" but still processes the transaction, that log line is the whole finding.

---

## Remediation

1. **Prefer redirect or IFRAME integrations** where the product allows it — they minimise both PCI scope and the amount of price-bearing data that transits the merchant's own trust boundary.
2. **Never let a price field travel from client to server** — application requests should carry item identifiers and quantities only; the server prices from its own catalogue at every step, including re-pricing at commit rather than trusting an earlier quote (see [[Process-Timing-Attacks]] for the general stale-decision case).
3. **Verify gateway callbacks/results independently of the browser redirect** — a server-to-server webhook, a signed and time-bound token, or an explicit status query back to the gateway's API, never "the browser arrived at `/success`."
4. **Enable and correctly validate every security feature the gateway offers** — encrypted fields, secure hashes — and reject the transaction outright when a hash is absent or invalid rather than merely logging it.
5. **Apply the same numeric bounds to payment fields that [[Numeric-and-Currency-Abuse]] recommends generally**: no negative quantities or amounts outside an explicit refund path, bounded magnitude, exact decimal arithmetic, and currency bound to the object rather than trusted from the request.
6. **Make the checkout flow idempotent and re-validated at every step**, per [[Flow-Order-Bypass]] — re-check basket contents, shipping eligibility and discount eligibility at commit, not only when each was first applied.
7. **Enforce minimum amounts on any arbitrary-value payment feature** to keep processing fees from exceeding the amount collected.

---

## References

- [OWASP WSTG (dev) — 4.10.10 Test Payment Functionality (WSTG-BUSL-10, v5.0-dev)](https://raw.githubusercontent.com/OWASP/wstg/master/document/4-Web_Application_Security_Testing/10-Business_Logic_Testing/10-Test-Payment-Functionality.md)
- [PCI Security Standards Council — PCI DSS](https://www.pcisecuritystandards.org/)
- [Visa — Processing E-Commerce Payments guidance](https://usa.visa.com/)
- [CWE-840 — Business Logic Errors](https://cwe.mitre.org/data/definitions/840.html)
- [CWE-362 — Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')](https://cwe.mitre.org/data/definitions/362.html)

---

## Related

- [[Coupon-and-Discount-Stacking]] — full discount-code reuse, stacking and eligibility mechanics (`WSTG-BUSL-01`/`-05`).
- [[Numeric-and-Currency-Abuse]] — the sign/magnitude/rounding/currency arithmetic this note applies to payment fields specifically.
- [[Flow-Order-Bypass]] — multi-step-flow tampering in general; this note's skip-payment and out-of-sequence sections are its payment instance.
- [[Race-Conditions-and-TOCTOU]] — concurrent-request testing against payment endpoints.
- [[Limit-Overrun-Races]] — atomic-update and idempotency-key remediation for payment-confirmation races.
- [[Process-Timing-Attacks]] — the general stale-decision/timing-window case (`WSTG-BUSL-04`) that time-delayed price submission instantiates.
- [[Trust-Boundary-Confusion]] — client-rendered values (a displayed price) trusted on the way back, the same failure this note's hidden-field tampering exploits.
- [[Business-Logic-Flaw-Taxonomy]] — where this case sits among the other business-logic families.
