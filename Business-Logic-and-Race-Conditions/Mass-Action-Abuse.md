# Mass Action Abuse

The user interface lets you do one thing at a time, so the developer checked the rules once per request — and then shipped a bulk endpoint, an array parameter or a GraphQL document that performs a thousand operations inside that single check.

> [!warning] Authorised use only
> This is the most destructive class in the module. One request can delete a thousand records, send a thousand emails to real people, invite a thousand users, or run up a genuine bill on an SMS gateway — and unlike a race condition, it does not need to succeed by luck. Test only with written authorisation, prefer staging, and prove the flaw at the **smallest batch size that demonstrates it**: two elements proves per-element authorisation is missing just as conclusively as two thousand, and only one of those is recoverable. Never include another party's real identifiers in a destructive batch, and agree a reversal path before you send anything.

---

## Overview

A batch endpoint changes the unit of work without changing the unit of enforcement. Everything the application checks *per request* — authorisation, rate limits, quotas, cost accounting, audit logging, transactionality — is now amortised across an arbitrary number of operations that the attacker chooses.

That produces four distinct findings, and a given endpoint often has all four:

| Failure | The check that happens once | The consequence |
| --- | --- | --- |
| **Authorisation per batch** | "Is the caller allowed to use this endpoint?" | Elements the caller does not own are processed — [[Insecure-Direct-Object-References(IDOR)]] at scale |
| **Limits per request** | Rate limit, quota, "at most 5 invites" | The limit counts requests; the attacker counts operations |
| **No atomicity** | One transaction assumed | Partial application leaves inconsistent state that no single-item path can produce |
| **Unbounded amplification** | One user action assumed | One request becomes N emails, N webhooks, N database writes, N third-party calls |

The last is the one that most often turns a Medium into a Critical, because the cost lands on the client and on uninvolved third parties. OWASP's API list names both halves directly: **API4:2023 Unrestricted Resource Consumption** and **API6:2023 Unrestricted Access to Sensitive Business Flows**, alongside **API1:2023 Broken Object Level Authorization** for the per-element case.

> [!info] Boundary with the rest of the module
> Mass action is the *volume* dimension of business logic — one request doing what the model assumed was many. [[Limit-Overrun-Races]] is the *timing* dimension — many requests arriving inside a window the model assumed was closed. They are often confused because both defeat "at most N", and they are fixed completely differently: a batch bypass is fixed by counting operations, a race by making the count atomic. Establish which you have by testing sequentially first: if one request with fifty elements exceeds the limit, it is this note; if fifty concurrent single-element requests do, it is the other.

---

## How It Works

### Where batches hide

They are rarely on the screen. The web UI does one at a time because that is what the designer drew; the API underneath was built for a mobile client, an import tool, an admin console or a partner integration.

| Shape | Example | Note |
| --- | --- | --- |
| Array parameter | `{"ids":[1,2,3]}`, `?id=1&id=2&id=3`, `?ids=1,2,3` | The most common, and often accepts a single value too |
| Explicit bulk route | `POST /api/items/bulk-delete`, `PATCH /api/users/batch` | Usually undocumented for the web client |
| Elasticsearch-style | `POST /_bulk` with newline-delimited operations | Common in search-backed applications |
| GraphQL field aliases | One document invoking the same mutation many times | See below — no bulk endpoint required |
| GraphQL / JSON-RPC batching | A JSON **array** of operations in one HTTP body | A transport convention, enabled by default in several servers |
| OData `$batch` | A multipart body of sub-requests | Enterprise .NET and SAP-adjacent stacks |
| Filter- or wildcard-driven | `DELETE /api/items?status=*`, `POST /api/users/notify?segment=all` | No list at all — the *selector* is the batch |
| File import | CSV or XLSX upload creating N records | Batch with a different content type |
| "Select all" | A UI affordance that posts a query rather than a list | Reveals the filter-driven endpoint above |

### The vulnerable shape: one check, N objects

```javascript
// VULNERABLE: authorisation is a property of the request, not of the elements.
app.post('/api/items/bulk-delete', requireLogin, async (req, res) => {
  const { ids } = req.body;                       // unbounded, unowned
  await db.query('DELETE FROM item WHERE id = ANY($1)', [ids]);
  res.json({ deleted: ids.length });
});
```

`requireLogin` establishes that *someone* is calling. Nothing establishes that the caller owns item 4471. The single-item route almost certainly gets this right — `DELETE /api/items/:id` will have an ownership check, because that is where the developer was thinking about ownership — and the bulk route was added later, by someone else, for an admin tool.

The correct shape checks each element and is explicit about what happens when one fails:

```javascript
// SECURE: bounded, per-element authorisation, atomic, and audited per element.
app.post('/api/items/bulk-delete', requireLogin, async (req, res) => {
  const ids = req.body.ids;
  if (!Array.isArray(ids) || ids.length === 0 || ids.length > 100) {
    return res.status(400).json({ error: 'ids must be an array of 1..100' });
  }

  await db.tx(async (t) => {
    for (const id of ids) {
      const item = await t.one('SELECT * FROM item WHERE id = $1 FOR UPDATE', [id]);
      if (!can(req.user, 'delete', item)) {
        throw new Forbidden(`not permitted on ${id}`);   // all-or-nothing
      }
      await t.none('DELETE FROM item WHERE id = $1', [id]);
      await audit.record(req.user.id, 'item.delete', id);  // one entry PER ELEMENT
    }
  });

  res.json({ deleted: ids.length });
});
```

Three properties do the work: the batch is **bounded**, each element is **authorised individually**, and the audit log records **one entry per element** rather than one per request. That last point is not cosmetic — a per-request audit entry saying "bulk delete, 1 000 items" is not an audit trail, and it is why historical abuse of these endpoints is so hard to reconstruct.

### Limits that count the wrong thing

Rate limiters, quotas and "at most N" rules are almost always implemented at the request layer — a middleware, a gateway rule, an API-management policy. They count HTTP requests. A batch endpoint decouples requests from operations, and the limit silently becomes meaningless:

- "Five invitations per day" enforced per request, against `POST /api/invites` accepting `{"emails":[...]}`.
- "Ten API calls per second" at the gateway, against a GraphQL document containing two hundred aliased mutations.
- "One password-reset email per hour" enforced on the endpoint, against a bulk reset in an admin tool the attacker reached via [[Unprotected-Admin-Functionality]].
- "Three OTP attempts" counted per request, against an endpoint that accepts an array of codes.

That last one is the highest-severity instance, because it converts a rate-limited guess into an offline-speed one. See [[Rate-limiting]] for why request-counting limiters are the wrong control here, and [[Broken-brute-force-protection-(multiple-credentials-per-request)]] for the authentication-specific form of exactly this bug.

### GraphQL: batching without a batch endpoint

GraphQL needs no bulk route, because **field aliases** let one document invoke the same field repeatedly, and the specification requires the server to resolve every one of them:

```graphql
mutation BruteForce {
  a0: verifyOtp(code: "000000") { ok }
  a1: verifyOtp(code: "000001") { ok }
  a2: verifyOtp(code: "000002") { ok }
  # ... continue to a999
}
```

One HTTP request, one entry in the gateway's rate-limit counter, a thousand verification attempts. The same trick applies to any expensive or limited field: `sendInvite`, `requestPasswordReset`, `applyCoupon`, `charge`.

Two further GraphQL-specific amplifiers: **query batching**, where the transport accepts a JSON *array* of operations in one body (a convention rather than a spec requirement, but enabled by default in several server implementations), and **nested-list cost amplification**, where `users { friends { friends { friends { … } } } }` multiplies the resolver count combinatorially without any batching at all. Depth and complexity limits are the specific defence and are in the Remediation section.

### Amplification onto third parties

The consequence that most often escapes the application entirely:

- **Email and SMS.** One request, N messages, to N real recipients who never asked for them. A bulk invite endpoint is a spam cannon with the client's domain reputation attached, and an SMS one is a direct financial loss ("denial of wallet"). The messages carry the client's branding, which makes it a phishing primitive as well.
- **Webhooks.** N outbound calls to a URL, potentially attacker-chosen — which is [[Server-Side-Request-Forgery]] with a multiplier.
- **Paid third-party APIs.** Address validation, credit checks, fraud scoring, LLM inference: each element is a metered call.
- **Database and search.** An unbounded `IN` clause, an unbounded scroll, or N+1 resolution can take the datastore down without any security bug in the traditional sense — [CWE-770](https://cwe.mitre.org/data/definitions/770.html) territory.

### Partial application

Where the batch is not transactional, a request that half-succeeds leaves state that no single-item path can produce: five of ten transfers applied, three of ten records deleted with their audit entries missing, a counter incremented ten times for four completed effects. The interesting attack is *deliberate* partial failure — put one element in the array that you know will fail, and see whether the failure rolls back the others, aborts the loop leaving a prefix applied, or is skipped so the batch continues. The three behaviours are three different findings, and the middle one is the worst.

---

## Finding It

### Step 1 — Try the plural everywhere

The cheapest and highest-yield probe in this note: take an endpoint that accepts one identifier and give it several.

```bash
BASE=https://target.example.com; C='Cookie: session=REDACTED'

# The same parameter repeated.
curl -sS -i -X POST "$BASE/api/items/delete" -H "$C" \
  -H 'Content-Type: application/x-www-form-urlencoded' --data 'id=4471&id=4472'

# A comma-separated list where a scalar was expected.
curl -sS -i -X POST "$BASE/api/items/delete" -H "$C" \
  -H 'Content-Type: application/x-www-form-urlencoded' --data 'id=4471,4472'

# A JSON array where a scalar was expected.
curl -sS -i -X POST "$BASE/api/items/delete" -H "$C" \
  -H 'Content-Type: application/json' -d '{"id":[4471,4472]}'

# The plural field name, which frequently exists alongside the singular.
curl -sS -i -X POST "$BASE/api/items/delete" -H "$C" \
  -H 'Content-Type: application/json' -d '{"ids":[4471,4472]}'
```

Serialisers differ, which is why all four are worth sending: PHP keeps the last value unless the parameter is named `id[]`; Node's `qs` builds an array from repeated keys; ASP.NET joins them with a comma; Java's `getParameterValues` returns all of them. An application whose handler reads the array form will process both.

### Step 2 — Hunt the bulk routes and the other clients

```bash
ffuf -u https://target.example.com/api/items/FUZZ -X POST \
     -H 'Content-Type: application/json' -H 'Cookie: session=REDACTED' -d '{}' \
     -w <(printf '%s\n' bulk batch bulk-delete bulk-update bulk_create batch-update \
                       _bulk import export notify-all delete-all mass sync) \
     -mc 200,201,204,207,400,401,403,405,422 -t 10
```

`400` and `422` are *positive* results — the route exists and is telling you the body is wrong; its error message frequently names the field it wanted. `207 Multi-Status` is the strongest possible signal: the endpoint is designed to report per-element outcomes, which means it is a batch route.

Then check the other consumers, because a batch endpoint usually exists for one of them: the mobile app, the admin console, a partner API, an older `/api/v1/` alongside `/api/v2/`, and the CSV import in the settings screen. [[Identify-Application-Entry-Points]] covers the enumeration; [[Analyzing-JavaScript-Files]] finds the endpoint names in the bundle.

For GraphQL, ask the schema directly — introspection lists every mutation, and the ones worth aliasing are the expensive and the limited:

```bash
curl -sS -X POST https://target.example.com/graphql \
  -H 'Content-Type: application/json' -H 'Cookie: session=REDACTED' \
  -d '{"query":"{ __schema { mutationType { fields { name args { name } } } } }"}' \
  | jq -r '.data.__schema.mutationType.fields[].name'
```

### Step 3 — The three diagnostic batches

Run these in order. Each isolates one of the four failures, and each is small.

1. **Two elements you own.** Establishes the batch works at all and gives you a baseline response shape.
2. **One element you own plus one you do not.** This is the authorisation test, and the response tells you which of three worlds you are in:
   - Whole request rejected → per-element authorisation exists and the batch is atomic. Good.
   - Your element processed, the other rejected, reported per element → per-element authorisation exists. Good, and the response format tells you it was designed for this.
   - **Both processed** → the finding.
   Use a second account you control for the "not yours" element. Never use a real third party's identifier to establish this.
3. **A limited operation, twice, in one request.** Take whatever the application caps — invites, resends, redemptions, OTP attempts — and put two of them in one batch. If the counter advances by one, the limit counts requests and the bypass is unbounded.

### Step 4 — Find the ceiling, carefully

Only after the above, and only with explicit authorisation, establish whether the batch size is bounded. Escalate gently — 10, 50, 100 — with a **non-destructive** operation (a read, a status query, a no-op update) rather than a delete or a send.

```bash
# Bounded escalation on a READ endpoint. Watch latency, not just status.
for n in 1 10 50 100 500; do
  python3 -c "import json,sys; print(json.dumps({'ids':list(range(1,$n+1))}))" > /tmp/b.json
  printf '%-5s ' "$n"
  curl -sS -o /dev/null --http2 -X POST -H 'Content-Type: application/json' \
    -H 'Cookie: session=REDACTED' --data @/tmp/b.json \
    -w '%{http_code} %{size_download} %{time_total}\n' \
    https://target.example.com/api/items/lookup
done
```

Latency growing linearly with `n` and no rejection at 500 is enough to report an unbounded batch. **Do not keep going to find the breaking point** — that is a denial-of-service test, it needs its own explicit authorisation, and the finding is already made.

---

## Exploitation

### Per-element authorisation missing

```http
POST /api/items/bulk-delete HTTP/2
Host: target.example.com
Cookie: session=REDACTED
Content-Type: application/json
Content-Length: 34

{"ids":[4471,9002]}
```

`4471` is yours; `9002` belongs to a second account you control.

```http
HTTP/2 200
Content-Type: application/json

{"deleted":2}
```

`{"deleted":2}` is the finding: the endpoint deleted an object the session had no claim to. Confirm from the second account that the object is gone — the count alone could be a miscount. Report it as broken object-level authorisation with a mass-action multiplier, and note in the write-up that the single-item route enforces ownership correctly, because that contrast is what makes the fix obvious to the developer.

### A rate limit that counts requests

The single-value form, rate-limited to five per day:

```http
POST /api/invites HTTP/2
Host: target.example.com
Cookie: session=REDACTED
Content-Type: application/json
Content-Length: 40

{"email":"tester+1@example.com"}
```

The array form, which the same limiter counts as one:

```http
POST /api/invites HTTP/2
Host: target.example.com
Cookie: session=REDACTED
Content-Type: application/json
Content-Length: 118

{"emails":["tester+1@example.com","tester+2@example.com","tester+3@example.com","tester+4@example.com"]}
```

```http
HTTP/2 200
Content-Type: application/json

{"sent":4,"quota_remaining":4}
```

`"quota_remaining":4` after four invitations is the entire proof — the quota decremented once for four operations. Use addresses on a domain you control; four is enough, and four thousand is a spam incident with your name on it.

### GraphQL aliasing against an attempt counter

```http
POST /graphql HTTP/2
Host: target.example.com
Cookie: session=REDACTED
Content-Type: application/json
Content-Length: 214

{"query":"mutation { a0: verifyOtp(code:\"000000\"){ ok } a1: verifyOtp(code:\"000001\"){ ok } a2: verifyOtp(code:\"000002\"){ ok } }"}
```

```http
HTTP/2 200
Content-Type: application/json

{"data":{"a0":{"ok":false},"a1":{"ok":false},"a2":{"ok":false}}}
```

Three attempts, one request, one increment of whatever counter the gateway keeps. Then check the counter: if `attempts_remaining` fell by one rather than three, the "three attempts then lock" control is bypassed by construction and the six-digit code is now brute-forceable in a handful of requests. Demonstrate with a small alias count against your own test identity and stop; the write-up needs the mechanism, not a recovered code. The authentication framing is [[2FA-bypass-using-a-brute-force-attack]].

### Deliberate partial failure

```http
POST /api/transfers/batch HTTP/2
Host: target.example.com
Cookie: session=REDACTED
Content-Type: application/json
Content-Length: 168

{"transfers":[{"to":"ACCT-9021","amount":"1.00"},{"to":"ACCT-INVALID","amount":"1.00"},{"to":"ACCT-9022","amount":"1.00"}]}
```

```http
HTTP/2 207
Content-Type: application/json

{"results":[{"status":"ok","ref":"TR-1"},{"status":"error","reason":"unknown account"},{"status":"ok","ref":"TR-2"}]}
```

Two transfers applied, one rejected, no rollback. Now the question that makes it a finding: **did the ledger balance?** Re-read the source balance and confirm it fell by exactly `2.00` and not by `3.00` or `1.00`. A batch that debits per element and credits per element with no transaction is where money goes missing, and the `207 Multi-Status` response is the application telling you it was designed that way.

### The filter-driven batch

```http
POST /api/users/notify HTTP/2
Host: target.example.com
Cookie: session=REDACTED
Content-Type: application/json
Content-Length: 62

{"segment":"all","template":"promo","subject":"Test"}
```

There is no array here at all — the *selector* is the batch, and `"segment":"all"` is a request to email every user the system has. This is the most dangerous shape in the note precisely because it does not look like one, and it is the one to test **only** against a staging environment with synthetic recipients, or not at all. If the scope does not clearly cover it, report the reachability of the endpoint by a non-privileged session and stop there; that is a complete finding without sending anything.

---

## Impact

| Aspect | Detail |
| --- | --- |
| Confidentiality | Bulk read endpoints without per-element authorisation are a data-exfiltration primitive: one request, thousands of records |
| Integrity | Mass modification or deletion of records the caller does not own; partial application producing states no single-item path can reach |
| Availability | Unbounded batches exhaust database connections, memory and worker pools; the client's own admin tools frequently trip this accidentally |
| Financial | Metered third-party calls, SMS and email costs, and any per-element paid operation, multiplied by an attacker-chosen factor |
| Third-party harm | Bulk email and SMS reach real recipients under the client's branding, damaging domain reputation and creating a phishing primitive |
| Control bypass | Every request-counting limit — rate limits, quotas, "at most N" — is silently void |
| Auditability | Per-request logging means the abuse cannot be reconstructed afterwards; this is often discovered *during* the incident |
| Severity range | Medium (a bulk read of your own objects with no bound) to Critical (mass deletion or mass notification across tenants) |
| Primary CWEs | [CWE-639](https://cwe.mitre.org/data/definitions/639.html), [CWE-770](https://cwe.mitre.org/data/definitions/770.html), [CWE-799](https://cwe.mitre.org/data/definitions/799.html), [CWE-863](https://cwe.mitre.org/data/definitions/863.html) |
| OWASP API Top 10 (2023) | API1 Broken Object Level Authorization, API4 Unrestricted Resource Consumption, API6 Unrestricted Access to Sensitive Business Flows |
| OWASP WSTG | WSTG-BUSL-05 (number of times a function can be used), WSTG-BUSL-07 (defenses against application misuse) |

---

## Detection

> [!important] Nothing about a batch request is anomalous at the request layer
> One well-formed POST with a JSON array is one well-formed POST with a JSON array. A rate limiter counting requests sees a single request — which is precisely the bug. A WAF sees valid JSON. **Detection here is operation-level accounting and data-integrity checking**: count and log what the request *did*, not that it happened, and watch the business metrics that N-at-once distorts. If the application only logs at request granularity, the first honest finding to report is that this class would be undetectable and unreconstructable in an incident.

### Instrument per operation, not per request

Every element in a batch emits its own audit record: actor, operation, object id, outcome, and the batch id that groups them. With that in place, the queries become trivial and the incident becomes reconstructable:

```sql
-- Requests that touched an unusual number of objects.
SELECT batch_id, actor_id, operation, COUNT(*) AS elements, MIN(ts) AS at
  FROM audit_log
 GROUP BY batch_id, actor_id, operation
HAVING COUNT(*) > 50
 ORDER BY elements DESC;

-- Elements in a batch whose object belonged to someone other than the actor.
SELECT a.batch_id, a.actor_id, a.object_id, o.owner_id
  FROM audit_log a JOIN item o ON o.id = a.object_id
 WHERE o.owner_id <> a.actor_id;

-- Batches that touched more than one tenant: the cross-tenant signature.
SELECT batch_id, COUNT(DISTINCT tenant_id) AS tenants
  FROM audit_log GROUP BY batch_id HAVING COUNT(DISTINCT tenant_id) > 1;

-- Quota consumed versus operations performed: the request-counting bypass.
SELECT q.actor_id, q.consumed AS quota_units, COUNT(a.id) AS operations
  FROM quota_usage q JOIN audit_log a ON a.actor_id = q.actor_id
 WHERE q.window_start > NOW() - INTERVAL '1 day'
 GROUP BY q.actor_id, q.consumed
HAVING COUNT(a.id) > q.consumed;
```

That last query is the whole class in one statement: **operations performed should never exceed quota units consumed.** Where they do, something counted requests when it should have counted work.

### Business metrics

- **Objects modified per request** — a distribution, with an alert on the tail. In a healthy application driven by a UI that does one at a time, this is overwhelmingly `1`, and every excursion is worth a look.
- **Deletions per actor per hour**, with a threshold set to what a human clicking a UI can physically achieve.
- **Outbound email and SMS per actor per hour**, and per *recipient domain* — a burst to one domain is a different problem from a burst across many.
- **Third-party API spend per actor**, which finance often already has and security rarely asks for.
- **Batch-size distribution over time.** A new mode appearing at 100 or 1 000 is either a new integration or an attacker, and telling those apart takes one question to the integrations team.
- **Ratio of API operations to API requests**, tracked as a single number. It should be stable; a step change means someone found the batch endpoint.

### Application-level signals

Reject a batch that exceeds the maximum size, **log the attempt**, and alert — a request with 5 000 elements against a limit of 100 is not a client bug. Log per-element authorisation denials individually, so a batch with one denied element is visible as a probe rather than as a single request-level `403`. For GraphQL, log the operation's **complexity score and alias count**, not just its name: a document with 900 aliases of one mutation has an unmistakable shape.

### What does not work

Request-rate limiting, by construction. WAF signatures, because the payload is valid. And per-request audit logging, which is the specific gap that makes historical reconstruction impossible — the log entry says "bulk delete by user 4471" and cannot tell you what was deleted.

---

## Remediation

### 1. Authorise every element, every time

The batch handler calls the **same** authorisation function the single-item handler calls, once per element, with no shortcut. If that means N checks, the answer is to make the check cheap or to bound N — not to skip it. A shared service-layer method that both routes call is the structural fix, because it removes the possibility of the two paths drifting apart.

### 2. Bound the batch, explicitly and server-side

Declare a maximum element count per endpoint, enforce it in the request schema, and reject rather than truncate. Silently processing the first hundred of five thousand is a partial-application bug wearing a safety hat. Bound the request body size as well, at the reverse proxy, so an enormous array never reaches the application.

### 3. Count operations, not requests

Every quota, rate limit and cost control charges **per element**. A request performing fifty operations consumes fifty units. This is the single change that closes the entire limit-bypass half of this note, and it usually means moving the limiter from the gateway — which only sees requests — into the application, which knows how much work it did. See [[Rate-limiting]].

```python
# SECURE: the limiter is charged for the work, not for the call.
def bulk_invite(actor, emails):
    if len(emails) > MAX_BATCH:
        audit.oversized_batch(actor.id, len(emails))     # reject AND record
        raise BadRequest(f"at most {MAX_BATCH} recipients")

    # Atomic reservation of N units; INCRBY is one operation, so this cannot be raced.
    used = redis.incrby(f"invites:{actor.id}:{today()}", len(emails))
    if used > DAILY_LIMIT:
        redis.decrby(f"invites:{actor.id}:{today()}", len(emails))
        raise TooManyRequests("daily invite quota exceeded")

    for email in emails:
        authorise(actor, "invite", email)
        send_invite(actor, email)
        audit.record(actor.id, "invite.sent", email, batch=current_batch_id())
```

Note that the reservation is a single atomic `INCRBY` of the whole batch size rather than a read-check-write per element — otherwise the fix reintroduces [[Limit-Overrun-Races]] at the quota.

### 4. Decide atomicity deliberately, and say which you chose

Either the batch is a transaction (all elements succeed or none do, returning a single status) or it is a set of independent operations (returning a per-element result, conventionally `207 Multi-Status`). Both are defensible; the failure is having neither — a loop that half-applies and returns `200`. For anything touching money or entitlements, choose the transaction.

### 5. Audit per element

One audit record per element, carrying a batch identifier that groups them. This is what makes the detection above possible and what makes an incident reconstructable. It costs a row per operation and it is the difference between "we deleted some things" and a recovery plan.

### 6. GraphQL-specific controls

- **Query complexity and depth limits**, evaluated before execution and rejecting over-budget documents. Depth alone is insufficient — a flat document with 900 aliases is depth 2.
- **Cap the number of aliases** for expensive or limited fields, or apply the rate limit inside the resolver so each invocation is charged.
- **Disable array batching** at the transport unless a consumer genuinely needs it; where it is needed, count the operations in the array against the limit.
- **Disable introspection in production**, which raises the cost of finding the interesting mutations without being a control in itself.
- Persisted or allow-listed queries remove the whole class for first-party clients, at the cost of flexibility.

### 7. Push large jobs asynchronous, with a quota

Genuinely large operations — an import, a segment-wide notification, a mass export — belong in a queued job with an explicit quota, an approval step where the blast radius warrants it, a rate-limited worker, and a visible record of who requested it. That converts an attacker's single request into a job someone can see and cancel.

### 8. Do not forget the filter-driven form

`{"segment":"all"}` and `DELETE ?status=*` need the same treatment as an array: bound the selector's result count, require an explicit confirmation token for operations above a threshold, authorise the *scope* and not just the endpoint, and log the resolved element list rather than the filter expression.

---

## References

- [OWASP API Security Top 10 (2023) — API1 Broken Object Level Authorization, API4 Unrestricted Resource Consumption, API6 Unrestricted Access to Sensitive Business Flows](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)
- [OWASP WSTG — 4.10.5 Test Number of Times a Function Can Be Used Limits (WSTG-BUSL-05)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/05-Test_Number_of_Times_a_Function_Can_Be_Used_Limits)
- [OWASP WSTG — 4.10.7 Test Defenses Against Application Misuse (WSTG-BUSL-07)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/07-Test_Defenses_Against_Application_Misuse)
- [CWE-639 — Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
- [CWE-770 — Allocation of Resources Without Limits or Throttling](https://cwe.mitre.org/data/definitions/770.html)
- [CWE-799 — Improper Control of Interaction Frequency](https://cwe.mitre.org/data/definitions/799.html)
- [CWE-863 — Incorrect Authorization](https://cwe.mitre.org/data/definitions/863.html)
- [GraphQL specification — Field Alias](https://spec.graphql.org/October2021/#sec-Field-Alias)
- [MDN — HTTP response status 207 Multi-Status](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Status/207)
- [RFC 4918 §13 — Multi-Status Response (IETF)](https://www.rfc-editor.org/rfc/rfc4918#section-13)

---

## Related

- [[Limit-Overrun-Races]] — the timing dimension of the same "at most N" rule; test sequentially first to establish which of the two you have.
- [[Business-Logic-Flaw-Taxonomy]] — where volume abuse sits relative to the five families, and the rule ledger that surfaces the limits worth attacking.
- [[Client-Enforced-Constraint-Bypass]] — the UI does one at a time because it was drawn that way; this is what the API underneath accepts.
- [[Trust-Boundary-Confusion]] — each element in a batch is an identifier the client chose, with all the same provenance problems and a multiplier.
- [[Coupon-and-Discount-Stacking]] — the array-parameter trick applied to promotion codes.
- [[Flow-Order-Bypass]] — completing many flows in one request rather than one flow out of order.
- [[Numeric-and-Currency-Abuse]] — a numeric flaw multiplied by the batch size, in one request.
- [[Insecure-Direct-Object-References(IDOR)]] — the per-element authorisation failure, which is IDOR with a multiplier.
- [[Access-Control-Vulnerabilities-in-Web-Applications]] — the object-level and function-level checks a batch route tends to skip.
- [[Unprotected-Admin-Functionality]] — where the bulk endpoints usually live, and how they are reached without an admin session.
- [[Rate-limiting]] — why a request-counting limiter is the wrong control, and what to count instead.
- [[Broken-brute-force-protection-(multiple-credentials-per-request)]] — the authentication-specific instance of many operations in one request.
- [[2FA-bypass-using-a-brute-force-attack]] — the OTP framing of the GraphQL aliasing attack above.
- [[Server-Side-Request-Forgery]] — outbound webhook fan-out, where the multiplier meets an attacker-chosen URL.
- [[Identify-Application-Entry-Points]] — finding the bulk routes that only the mobile or admin client calls.
