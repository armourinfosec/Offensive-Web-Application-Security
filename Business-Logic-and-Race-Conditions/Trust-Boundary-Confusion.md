# Trust Boundary Confusion

Family A of the logic taxonomy: the server sends a value to the client, the client sends it back, and the server treats the returned copy as though it still carried the authority of the original.

> [!warning] Authorised use only
> Proving this class means completing a transaction at a price you chose, holding a role you granted yourself, or acting on a record belonging to another tenant — all with perfectly well-formed requests that the application accepts as legitimate. Test only with written authorisation, use accounts and tenants you own, prove the flaw with the smallest possible privilege or monetary delta, and stop as soon as it is demonstrated. Do not enumerate other tenants' data to "show impact"; a single authorised cross-boundary read, evidenced and reversed, is the finding.

---

## Overview

The question in this family is never *"is the input validated?"* It is **"where did this value come from, and does the code still know?"** A price, a discount, a role, a tenant identifier, a computed eligibility flag — each was authoritative when the server produced it. Rendered into a form field, a JSON payload, a cookie or a token, it crosses a boundary and stops being authoritative. The bug is that the handler on the way back in cannot tell the difference.

The round trip takes six recognisable forms, and they are worth separating because they fail differently:

| Form | The round-tripped value | Why the code trusts it |
| --- | --- | --- |
| **Rendered field** | `price`, `total`, `discount`, `tier` in a hidden input or JSON body | "It came from our own form" |
| **Mass assignment** | Any attribute of a domain object, bound automatically from the body | The binder does not know which fields are sensitive |
| **Signed or encrypted blob** | A JWT claim, a signed cart, a ViewState, an encrypted cookie | The signature verified — but nothing checked it was *this* user's, *this* order's, *now* |
| **Provenance header** | `X-Forwarded-For`, `X-Real-IP`, `X-Original-URL`, `X-Internal-Request` | The proxy is supposed to set it |
| **Third-party callback** | A webhook body asserting a payment succeeded | "Only the provider can reach this endpoint" |
| **Inter-service assertion** | `user_id` or `tenant_id` passed between microservices | "Only service A can call service B" |

> [!info] Family A versus Family E
> [[Client-Enforced-Constraint-Bypass]] is about **where the rule was enforced** — a `max` attribute, a disabled button, a JavaScript check. This note is about **where the data came from** — a value the server itself produced and then believed on the way back. They overlap constantly in practice (a hidden `price` field is both), but the fixes diverge: Family E is fixed by re-enforcing the rule server-side, while Family A is fixed by *not round-tripping the value at all*. Adding server-side validation to a client-supplied price does not help if the thing being validated is the price itself. [[Business-Logic-Flaw-Taxonomy]] holds the placement of both among the five families.

---

## How It Works

### The rendered field, and why "validate it" is the wrong fix

```php
<?php
// VULNERABLE: the price is rendered into the page and read back from the request.
// The "validation" is real and completely beside the point.
$price = filter_input(INPUT_POST, 'price', FILTER_VALIDATE_FLOAT);
$qty   = filter_input(INPUT_POST, 'quantity', FILTER_VALIDATE_INT);

if ($price === false || $price < 0 || $qty === false || $qty < 1) {
    throw new ValidationException('bad input');
}

$cart->addLine($_POST['sku'], $qty, $price * $qty);   // price is whatever they sent
```

Every value is well-formed, positive and within range. The flaw is not the range — it is that `price` is in the request at all. The secure version does not validate the price; it never receives one:

```php
<?php
// SECURE: the client names the product. The server owns everything else.
$sku   = $this->catalogue->requireSku($_POST['sku']);      // allow-listed lookup
$qty   = $this->bounded((int) $_POST['quantity'], 1, self::MAX_QTY);
$price = $this->catalogue->priceFor($sku, $this->currentCurrency());   // server-side
$cart->addLine($sku, $qty, $price->multipliedBy($qty));
```

The same substitution applies to every value in this family: the client sends an **identifier**, the server resolves it to the **authority**.

### Mass assignment — the automated version of the same bug

Frameworks that bind a request body straight onto a domain object turn one careless line into "every attribute is client-controlled", which is [CWE-915](https://cwe.mitre.org/data/definitions/915.html):

```ruby
# VULNERABLE (Rails): permitting the whole params hash.
@user.update!(params[:user].permit!)      # role, credit_balance, tenant_id, everything

# SECURE: an explicit allow-list — strong parameters exist for exactly this.
@user.update!(params.require(:user).permit(:name, :email, :locale))
```

```php
<?php
// VULNERABLE (Laravel): $guarded = [] makes every column fillable.
class User extends Model { protected $guarded = []; }
User::find($id)->update($request->all());

// SECURE: name the columns a user may set.
class User extends Model { protected $fillable = ['name', 'email', 'locale']; }
```

```java
// VULNERABLE (Spring MVC): binding the request straight onto the entity.
@PostMapping("/profile")
public String update(@ModelAttribute User user) { repo.save(user); return "ok"; }

// SECURE: bind onto a DTO that physically cannot carry the sensitive fields,
// and reject unknown properties rather than ignoring them.
public record ProfileUpdate(String name, String email, String locale) {}
// spring.jackson.deserialization.fail-on-unknown-properties=true
```

Django's equivalent is a `ModelForm` with `fields = '__all__'`; the fix is naming the fields. The tell in every language is the same: **the endpoint accepts a field the form never renders.** That is why parameter discovery is the highest-yield step in Finding It.

The server-side sibling of this bug in JavaScript — where a deep merge of user-controlled JSON reaches `Object.prototype` — is [[Server-Side-Prototype-Pollution]]; the mechanism differs, the root cause ("bind untrusted structure onto a trusted object") is identical.

### Signed blobs: verified is not the same as bound

Signing the round-tripped value is the fix teams reach for first, and it is only half of one. A signature proves the value *was issued by us*. It does not prove it was issued **to this user, for this object, for this purpose, recently**. A signed price blob for a cheap SKU replayed onto an expensive order verifies perfectly.

The binding a signed or encrypted round-trip needs:

| Property | Mechanism | What its absence allows |
| --- | --- | --- |
| Subject | `sub` claim, or the user id inside the signed payload | Another user replays your blob |
| Object | The order, cart or record id inside the payload | Your blob replayed onto a different object |
| Audience / purpose | `aud` claim, or a purpose string | A blob issued for one endpoint accepted by another |
| Freshness | `exp`, `iat`, a nonce, or a `jti` recorded as used | Indefinite replay of a value that was true once |

Those claim names are [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519) (IETF); the JWT-specific failure modes — unverified signatures, algorithm confusion, `jku`/`jwk`/`kid` injection — are their own subject in [[JSON-Web-Tokens(JWT)]]. ASP.NET's ViewState is the same pattern with a MAC and its own history, covered in [[ASP-NET-ViewState-Attacks]]. Encrypting rather than signing changes nothing about binding: an opaque blob is still replayable, and if the mode is unauthenticated it may be malleable as well — see [[ECB-and-CBC-Mode-Attacks]] and [[Hash-Length-Extension-Attacks]] for the ways a homemade integrity scheme fails.

### Provenance headers

`X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto`, `X-Original-URL`, `X-Rewrite-URL` and bespoke inventions like `X-Internal-Request: true` are all values a *proxy* is supposed to set. An origin server that reads them without knowing whether its edge strips or appends them is trusting the client.

Two distinct failures: the edge **does not strip** an inbound header, so the client's copy arrives verbatim; or the edge **appends** to a list (`X-Forwarded-For` is defined as a comma-separated list) and the origin reads the *first* element, which is the client-supplied one. The correct read is the *last* element, or better, the trusted-proxy-aware header your platform provides. `X-Original-URL` and `X-Rewrite-URL` are worse still, because on some stacks they rewrite the path used for routing *after* the path used for authorisation — the mechanism behind [[URL-based-access-control-can-be-circumvented]]. The `Host` header is the same family and large enough to have its own note: [[HTTP-Host-Header-Attacks]].

### Third-party callbacks

A payment, shipping or identity provider posts to your endpoint and your handler changes state on the strength of it. Four ways this is trusted when it should not be:

1. **No verification at all** — the handler assumes only the provider knows the URL.
2. **Verification only when a signature header is present** — an absent header takes the "nothing to verify" branch. This is the single most common webhook flaw, and it is a fail-open.
3. **Verification over the wrong bytes** — the signature covers the raw body, but the framework parsed and re-serialised the JSON first. Stripe's guidance is explicit that "the request body must be the body string that Stripe sends in UTF-8 encoding without any changes", and that frameworks "might parse or mutate the data" — reordering keys or normalising whitespace breaks verification, and the tempting workaround of "verify loosely" removes the control.
4. **Signature valid, content not reconciled** — the event is genuine but asserts an amount, a currency or an order that your own records never asked for. Providers include a timestamp in the signed material for exactly this reason (Stripe's `Stripe-Signature` header is `t=...,v1=...`, where `t` is the timestamp that bounds replay); a handler that ignores it accepts a replay of a genuine old event.

### Inter-service assertions

Service B accepts `user_id` from service A "because only A can reach B". That premise fails the moment an SSRF, a misconfigured ingress, an over-broad service mesh policy or a compromised sidecar exists — and the finding is usually written up as the SSRF while the *actual* privilege escalation is this. See [[Server-Side-Request-Forgery]] for the reachability half and [[Routing-Based-SSRF]] for the ingress case.

---

## Finding It

### Step 1 — Diff what the server sends against what it accepts back

This is the core technique and it is mostly reading. For each state-changing endpoint, list the fields the server *renders or returns*, then list the fields the endpoint *accepts*. Every field in the intersection that the user has no business choosing is a candidate.

```bash
# Fields the server hands to the client.
curl -sS -H 'Cookie: session=REDACTED' https://target.example.com/api/cart \
  | jq -r 'paths(scalars) | join(".")' | sort -u > /tmp/sent.txt

# Fields the endpoint honours, including ones no form renders.
arjun -u https://target.example.com/api/cart/add -m JSON \
      --headers "Cookie: session=REDACTED" -t 5 --stable -oT /tmp/accepted.txt

comm -12 /tmp/sent.txt <(sort -u /tmp/accepted.txt)
```

Mine the front-end bundle for the same names — a field the API accepts often appears in the client's type definitions long before it appears in any request. See [[Analyzing-JavaScript-Files]].

```bash
curl -sS https://target.example.com/static/app.js \
  | grep -oiE '"(price|amount|total|discount|role|tier|plan|is_[a-z_]+|can_[a-z_]+|tenant_?id|account_?id|owner_?id|status|verified)"' \
  | sort -u
```

### Step 2 — Add the field back and see if the server notices

The probe is to take a field from a **response** and put it into a **request** that never carried it. Three outcomes, three different findings:

- **Accepted and honoured** — the finding.
- **Accepted and silently ignored** — no finding, but note it: an ignored field today is an honoured field after the next refactor, and a strict schema would have rejected it.
- **Rejected with an error naming the field** — good behaviour, and it also confirms the field exists.

Test **one field at a time**. Sending `price`, `role` and `tenant_id` together tells you nothing about which one the server honoured.

### Step 3 — Probe the signed blobs for binding, not for the signature

Do not start by attacking the cryptography. Start by attacking the *scope*:

1. Obtain a blob legitimately (a cheap SKU, a low tier, your own account).
2. Replay it **verbatim** onto a different object — another order, another cart, another endpoint.
3. Replay it verbatim **from a different session or account**.
4. Replay it **later** — hours, days — and see whether anything expires.
5. Replay it **twice** and see whether one-time use is enforced.

All five are unmodified replays; none requires touching the signature. If any of them works, the value is verified but unbound, and that is a complete finding on its own. Only then move on to the signature itself via [[JSON-Web-Tokens(JWT)]] or [[ASP-NET-ViewState-Attacks]].

### Step 4 — Probe headers and callbacks

```bash
# Does the origin see the client's copy of a proxy header?
curl -sS -o /dev/null -w '%{http_code}\n' \
  -H 'X-Forwarded-For: 127.0.0.1' -H 'X-Real-IP: 127.0.0.1' \
  -H 'X-Internal-Request: true' -H 'X-Original-URL: /admin/reports' \
  -H 'Cookie: session=REDACTED' https://target.example.com/admin/reports

# Send the webhook yourself, with no signature at all.
curl -sS -i -X POST https://target.example.com/webhook/payment \
  -H 'Content-Type: application/json' \
  -d '{"event":"payment.succeeded","order_id":"ORD-4471","amount":"0.00","currency":"GBP"}'
```

Order of webhook probes, because each isolates a different failure: **no signature header** (fail-open), **empty signature header**, **a syntactically valid but wrong signature** (does the error differ? a timing or message difference reveals whether comparison is constant-time), **a genuine old event replayed** (freshness), and **a genuine event with a mismatched amount or order id** (reconciliation).

`mitmproxy` is useful here for capturing what a real callback looks like before you forge one, and for observing which headers survive the edge:

```bash
mitmdump --listen-port 8080 -w /tmp/webhook.mitm '~u /webhook/'
```

---

## Exploitation

### The rendered price

The form the server produced:

```html
<form method="POST" action="/cart/add">
  <input type="hidden" name="sku"   value="LAPTOP-14">
  <input type="hidden" name="price" value="899.00">
  <input type="number" name="quantity" value="1" min="1" max="5">
  <button>Add to basket</button>
</form>
```

The request the server accepts:

```http
POST /cart/add HTTP/2
Host: target.example.com
Cookie: session=REDACTED
Content-Type: application/x-www-form-urlencoded
Content-Length: 44

sku=LAPTOP-14&price=1.00&quantity=1
```

```http
HTTP/2 200
Content-Type: application/json

{"cart_id":"CART-8812","lines":[{"sku":"LAPTOP-14","quantity":1,"unit_price":"1.00"}],"total":"1.00"}
```

Then check the *next* step: some applications carry the client's price into the cart display but re-derive it at checkout. Complete the flow and read the order record and the payment authorisation amount before declaring it. Removing the field entirely is the second test, and it sometimes works when tampering does not — a missing `price` may take a default-to-zero path.

### Mass assignment into a role

The profile form renders three fields. The API accepts more:

```http
PATCH /api/users/me HTTP/2
Host: target.example.com
Cookie: session=REDACTED
Content-Type: application/json
Content-Length: 88

{"name":"Test User","email":"test@example.com","role":"admin","email_verified":true}
```

```http
HTTP/2 200
Content-Type: application/json

{"id":4471,"name":"Test User","email":"test@example.com","role":"admin","email_verified":true}
```

The response echoing `"role":"admin"` is suggestive but not proof — some serialisers echo the input. Prove it by **re-fetching the object in a new request** and then by **exercising the privilege**: request an admin-only endpoint and show it succeeds. Field names worth trying, one at a time: `role`, `roles`, `is_admin`, `isAdmin`, `admin`, `permissions`, `scope`, `scopes`, `tier`, `plan`, `subscription`, `credit_balance`, `points`, `verified`, `email_verified`, `kyc_status`, `tenant_id`, `org_id`, `owner_id`, `created_at`, `id`. The last two matter more than they look: a writable `id` is object takeover, and a writable `created_at` can defeat an age-based rule.

Where the target's role model is the interesting part rather than the binding, [[User-role-can-be-modified-in-user-profile]] and [[User-role-controlled-by-request-parameter]] cover the access-control framing.

### Replaying a signed blob onto another object

```http
POST /checkout/apply-quote HTTP/2
Host: target.example.com
Cookie: session=REDACTED
Content-Type: application/json
Content-Length: 178

{"order_id":"ORD-4472","quote":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJza3UiOiJDQUJMRS0wMSIsInByaWNlIjoiNS4wMCJ9.REDACTED-SIGNATURE"}
```

The `quote` was issued legitimately for a £5 cable on order `ORD-4471`. Nothing about it has been modified — the signature is genuine and verifies. It is being presented against a different order. If the server accepts it, the payload carried no `sub`, no order binding, no `aud` and no `exp`, and the whole quoting mechanism is decorative. Write it up as a *binding* failure, not a cryptography failure, because the remediation is different and a team told "your signing is broken" will go and rotate a key.

### Forging an unsigned callback

```http
POST /webhook/payment HTTP/2
Host: target.example.com
Content-Type: application/json
Content-Length: 96

{"event":"payment.succeeded","order_id":"ORD-4471","amount":"899.00","currency":"GBP","reference":"pi_forged"}
```

```http
HTTP/2 200
Content-Type: application/json

{"received":true}
```

`{"received":true}` proves nothing on its own — providers expect a bare `200` and handlers often return one before doing any work. The proof is the **order status**: re-fetch `ORD-4471` and show it moved to `PAID` with `reference: pi_forged`, a reference your system never issued. That last detail is the strongest single piece of evidence in the report, because it demonstrates the missing reconciliation as well as the missing signature.

### Header trust

```http
GET /admin/reports HTTP/2
Host: target.example.com
Cookie: session=REDACTED
X-Forwarded-For: 127.0.0.1
X-Real-IP: 10.0.0.5
X-Internal-Request: true
```

Try each header alone before trying them together. `X-Forwarded-For: 127.0.0.1, 203.0.113.9` is a separate test from the single-value form, because it distinguishes an origin reading the first element from one reading the last. When the header rewrites the path rather than the identity, the finding is a routing bypass — see [[URL-based-access-control-can-be-circumvented]] and [[Referer-based-access-control]] for the neighbouring shapes.

---

## Impact

| Aspect | Detail |
| --- | --- |
| Financial | Direct — arbitrary prices, self-granted discounts and credits, orders marked paid without payment |
| Authorisation | Vertical escalation where the round-tripped value is a role, tier, scope or permission; horizontal where it is an owner or tenant identifier |
| Multi-tenancy | A trusted `tenant_id` or `org_id` on the way back in collapses the tenant boundary entirely — usually the most serious form this family takes |
| Integrity | Records asserting facts the business never established: paid orders with no payment, verified identities with no verification |
| Severity range | Medium (a round-tripped display value with no downstream effect) to Critical (self-service admin, cross-tenant access, free goods) |
| Primary CWEs | [CWE-472](https://cwe.mitre.org/data/definitions/472.html), [CWE-915](https://cwe.mitre.org/data/definitions/915.html), [CWE-807](https://cwe.mitre.org/data/definitions/807.html), [CWE-345](https://cwe.mitre.org/data/definitions/345.html), [CWE-602](https://cwe.mitre.org/data/definitions/602.html) |
| OWASP WSTG | WSTG-BUSL-02 (ability to forge requests), WSTG-BUSL-03 (integrity checks) |

---

## Detection

> [!important] Nothing here looks anomalous to security telemetry
> `price=1.00` is a well-formed decimal. `role=admin` is a valid enum member. A forged webhook is a well-formed JSON POST to a public endpoint. A WAF has no signature, and an IDS sees ordinary traffic. **Detection for this family is data-integrity checking and reconciliation against an external source of truth** — comparing what your database says happened against what the catalogue, the payment provider and the identity system say happened. Route the alerts to whoever owns the ledger and the tenancy model, not only to the SOC.

### Reconcile against the authority that was bypassed

```sql
-- A line priced at anything other than the catalogue price at order time.
SELECT l.order_id, l.sku, l.unit_price, p.price AS catalogue_price
  FROM order_line l
  JOIN price_history p
    ON p.sku = l.sku AND l.created_at BETWEEN p.valid_from AND COALESCE(p.valid_to, 'infinity')
 WHERE l.unit_price <> p.price;

-- Orders marked paid with no payment intent your system ever created.
SELECT o.id, o.status, o.payment_ref
  FROM orders o
  LEFT JOIN payment_intent pi ON pi.reference = o.payment_ref
 WHERE o.status IN ('PAID','SHIPPED','DELIVERED') AND pi.id IS NULL;

-- Callbacks received with no matching outbound request: the Family A signature.
SELECT w.id, w.received_at, w.reference
  FROM webhook_event w
  LEFT JOIN payment_intent pi ON pi.reference = w.reference
 WHERE pi.id IS NULL;

-- Privilege changes with no administrative action behind them.
SELECT a.user_id, a.old_role, a.new_role, a.changed_at, a.changed_by
  FROM role_audit a
 WHERE a.new_role <> a.old_role
   AND NOT EXISTS (SELECT 1 FROM admin_action x
                    WHERE x.subject_user_id = a.user_id
                      AND x.kind = 'role_change'
                      AND x.ts BETWEEN a.changed_at - INTERVAL '1 minute' AND a.changed_at);

-- Rows whose tenant does not match the tenant of the actor who created them.
SELECT r.id, r.tenant_id, u.tenant_id AS actor_tenant
  FROM record r JOIN users u ON u.id = r.created_by
 WHERE r.tenant_id <> u.tenant_id;
```

The `payment_intent` left join generalises: **every inbound assertion should have a matching outbound request that asked for it.** A callback, a role change or a state transition with no antecedent in your own records changed state without your system ever having initiated it, and that is true whether the mechanism was a forged webhook, a replayed blob or a mass-assigned field.

### Make the rejection loud

Once a strict schema rejects unknown fields, **every rejection is a signal**. A request carrying `role` to an endpoint whose DTO has no `role` is not a client bug, it is a probe — log the field name, the endpoint and the actor, and alert on any occurrence rather than on a rate. The same for a signature verification failure on a webhook, an unbound blob rejected for a subject or audience mismatch, and an inbound proxy header arriving at the origin after the edge should have stripped it. These are the only request-shaped signals this family produces, and they exist only if the code was fixed to reject rather than ignore — which is the argument for choosing `fail-on-unknown-properties` over silent tolerance.

### Business metrics

- **Realised margin per SKU** against catalogue margin. A round-tripped price shows up here before it shows up anywhere else.
- **Discount as a share of gross merchandise value**, per hour, with a step-change alert.
- **Count of privilege escalations per day**, which in most organisations should be a small number attributable to named tickets.
- **Webhook volume versus outbound intent volume** — these should track; a divergence is either an integration bug or an attack, and both need investigating.

### What does not work

Scanners and WAFs, as above. Input validation, because the values are valid. And code review that reads each handler for injection sinks will pass straight over `$model->update($request->all())` — the review pass that catches this one asks *"which of these fields did the user have the authority to set?"*, which is a data-flow and authority question rather than a taint question. See [[Source-to-Sink-Taint-Tracing]] for why the standard pass misses it and [[Framework-Specific-Review]] for the binder conventions to grep for.

---

## Remediation

### 1. Do not round-trip authority

The client sends an identifier; the server resolves it. A price comes from the catalogue, a discount from the promotions service, a role from the identity store, a tenant from the session. If a value determines price, entitlement, identity or state, it does not belong in a request body — and no amount of validation on the returned copy substitutes for looking it up.

### 2. Bind with an explicit allow-list, and reject unknown fields

Never bind a request body directly onto a domain object. Bind onto a DTO or a form object that physically cannot hold the sensitive fields, and configure the deserialiser to **fail** on unknown properties rather than ignore them — the strictness is what converts a future refactor's mistake into a test failure and a probe into an alert.

| Stack | Allow-list mechanism | Strictness switch |
| --- | --- | --- |
| Rails | `params.require(:user).permit(:name, :email)` | `ActionController::Parameters` raises on `permit!` misuse in strict mode |
| Laravel | `protected $fillable = [...]` (never `$guarded = []`) | `Model::preventSilentlyDiscardingAttributes()` |
| Spring Boot | Bind to a `record`/DTO, not the entity | `spring.jackson.deserialization.fail-on-unknown-properties=true` |
| Django | `ModelForm` with explicit `fields` (never `'__all__'`) | Serializer `extra_kwargs` / DRF `read_only_fields` |
| Express | Validate against a schema (Zod, Joi, Ajv) | `.strict()` / `additionalProperties: false` |

Mark server-owned fields read-only at the serialisation layer as well, so they can be *returned* without being *accepted*.

### 3. If a value must travel through the client, integrity-protect **and bind** it

Signing alone is half a fix. The signed payload carries, at minimum, the subject, the object it applies to, a purpose or audience, an issue time and an expiry — and one-time values carry an identifier the server records as consumed. Verify with a constant-time comparison (`hash_equals` in PHP, `hmac.compare_digest` in Python, `crypto.timingSafeEqual` in Node) and prefer an authenticated construction over a homemade hash-and-concatenate. The failure modes of rolling your own are in [[Hash-Length-Extension-Attacks]] and [[Cryptographic-Vulnerabilities]].

### 4. Verify callbacks over the raw bytes, fail closed, and reconcile

```python
# SECURE: raw body, constant-time compare, fail closed, then reconcile.
import hmac, hashlib, time

def handle_webhook(raw_body: bytes, headers: dict, secret: bytes) -> None:
    sig = headers.get("X-Signature")
    if not sig:
        raise Unauthorized("missing signature")        # absent header is a REJECT, not a skip

    ts, provided = parse_signature_header(sig)
    if abs(time.time() - ts) > 300:
        raise Unauthorized("stale callback")           # bounds replay of a genuine event

    expected = hmac.new(secret, f"{ts}.".encode() + raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, provided):
        raise Unauthorized("bad signature")

    event = json.loads(raw_body)                       # parse AFTER verifying
    intent = payment_intents.find(event["reference"])  # reconcile against our own record
    if intent is None or intent.amount_minor != event["amount_minor"] \
       or intent.currency != event["currency"]:
        raise Conflict("callback does not match any outstanding intent")
```

Four properties, all necessary: the signature covers the **raw** body (so the framework must not parse it first — in Express, mount the JSON body parser *after* the webhook route), an **absent** signature is rejected, the timestamp **bounds replay**, and the content is **reconciled** against a record your own system created. A valid signature proves the provider sent it; only reconciliation proves you asked for it.

### 5. Normalise provenance at the edge

The edge proxy **strips** every inbound `X-Forwarded-*`, `X-Real-IP`, `X-Original-URL`, `X-Rewrite-URL` and bespoke internal header, then sets the ones it owns. The origin reads only the platform's trusted-proxy-aware value, never the raw header, and never the first element of a list it did not construct. Anything the edge cannot strip, the origin must not trust.

### 6. Authenticate services to each other

"Only service A can reach service B" is a network assumption, and networks change. Service B authenticates the caller — mTLS, a signed service token, a mesh identity — and derives the acting user from a credential it can verify, not from a `user_id` field in the body. Where a user identity must propagate, propagate a token bound to that user rather than a bare identifier.

### 7. Assert the invariant at commit

Even with all of the above, assert at the point of commit that the order total equals the catalogue-derived total, that the actor's tenant matches the record's tenant, and that a state transition has an antecedent. These assertions are cheap, they are the same expressions as the detection queries, and they turn a future regression into an exception rather than a silent loss.

---

## References

- [OWASP WSTG — 4.10.2 Test Ability to Forge Requests (WSTG-BUSL-02)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/02-Test_Ability_to_Forge_Requests)
- [OWASP WSTG — 4.10.3 Test Integrity Checks (WSTG-BUSL-03)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/03-Test_Integrity_Checks)
- [OWASP Cheat Sheet Series — Mass Assignment](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html)
- [CWE-472 — External Control of Assumed-Immutable Web Parameter](https://cwe.mitre.org/data/definitions/472.html)
- [CWE-915 — Improperly Controlled Modification of Dynamically-Determined Object Attributes](https://cwe.mitre.org/data/definitions/915.html)
- [CWE-807 — Reliance on Untrusted Inputs in a Security Decision](https://cwe.mitre.org/data/definitions/807.html)
- [CWE-345 — Insufficient Verification of Data Authenticity](https://cwe.mitre.org/data/definitions/345.html)
- [RFC 7519 — JSON Web Token (JWT), registered claims `sub`, `aud`, `exp`, `jti` (IETF)](https://www.rfc-editor.org/rfc/rfc7519)
- [RFC 7239 — Forwarded HTTP Extension (IETF)](https://www.rfc-editor.org/rfc/rfc7239)
- [MDN — `X-Forwarded-For`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Forwarded-For)
- [Stripe documentation — Webhook signature verification and the raw request body](https://docs.stripe.com/webhooks/signature)
- [Rails Guides — Action Controller: Strong Parameters](https://guides.rubyonrails.org/action_controller_overview.html#strong-parameters)
- [Laravel documentation — Eloquent mass assignment](https://laravel.com/docs/eloquent#mass-assignment)

---

## Related

- [[Business-Logic-Flaw-Taxonomy]] — the five-family model; this note is Family A, and the taxonomy places it against the others.
- [[Client-Enforced-Constraint-Bypass]] — the sibling family: the rule enforced only in the client, rather than the value round-tripped through it.
- [[Numeric-and-Currency-Abuse]] — what an attacker does with the price or amount once the server accepts one from the client.
- [[Coupon-and-Discount-Stacking]] — a discount value round-tripped through the cart is this family wearing a promotions badge.
- [[Flow-Order-Bypass]] — flow identifiers and step decisions carried by the client, replayed into the wrong flow.
- [[Mass-Action-Abuse]] — batch endpoints where one round-tripped identifier per element multiplies the blast radius.
- [[Insecure-Direct-Object-References(IDOR)]] — the identity half of this family, where the round-tripped value is an object id.
- [[User-role-can-be-modified-in-user-profile]] — the concrete mass-assignment-to-role case, framed as access control.
- [[User-role-controlled-by-request-parameter]] — the same escalation via a request parameter rather than a bound attribute.
- [[JSON-Web-Tokens(JWT)]] — signed client-held state, its claim binding, and the ways the signature itself fails.
- [[ASP-NET-ViewState-Attacks]] — the .NET incarnation of a signed round-tripped state blob.
- [[Server-Side-Prototype-Pollution]] — the JavaScript form of binding untrusted structure onto a trusted object.
- [[HTTP-Host-Header-Attacks]] — the provenance header large enough to be its own subject.
- [[URL-based-access-control-can-be-circumvented]] — `X-Original-URL` and friends rewriting the path after authorisation ran.
- [[Server-Side-Request-Forgery]] — how "only service A can reach service B" stops being true.
- [[Framework-Specific-Review]] — the binder and serialiser conventions to grep for in a code review.
