# Broken brute-force protection (multiple credentials per request)

The lockout counts login *requests*. The endpoint accepts an array of passwords in one request. The unit the defence measures and the unit the attack uses are not the same thing, so a hundred guesses cost one attempt.

> [!warning] Authorised use only
> A single request here performs many credential verifications against a real account. It is high-volume password guessing compressed into traffic that looks trivial, and a successful guess authenticates you as another user. Use accounts you created, keep candidate lists short, and confirm scope — the low request count makes this feel harmless and it is not.

---

## Overview

This is the **wrong unit** failure from [[Brute-Force-Protection-Rate-Limiting]], and it is the most instructive of the four because nothing is bypassed. The lockout is present, correctly implemented, and fires exactly as designed. It simply measures the wrong thing:

```text
Defence measures:  requests to /login          → 1
Attack consumes:   password comparisons        → 100
```

Both statements are true simultaneously. The counter reads 1, the threshold is 3, and a hundred passwords have been tested.

The root cause is a JSON body deserialised into a value the code assumes is a string:

```json
{"username":"carlos","password":["123456","password","qwerty","letmein"]}
```

A handler written as `if (verify(body.password, user.hash))` against a language or library that iterates, coerces, or loosely compares an array will test each element. Nothing in the authentication logic was written to permit this — it emerged from a schema that never said *string*.

Classification: [CWE-307](https://cwe.mitre.org/data/definitions/307.html) *Improper Restriction of Excessive Authentication Attempts*, with the root cause at [CWE-20](https://cwe.mitre.org/data/definitions/20.html) *Improper Input Validation*. `WSTG-ATHN-03`.

---

## How It Works

### Why an array gets iterated

Different stacks reach the same outcome by different routes, which is why this is worth recognising rather than memorising:

| Stack behaviour | What happens |
| --- | --- |
| The framework's comparison helper accepts iterables | Each element is compared in turn; any match returns true |
| Loose equality against a coerced array | The array stringifies or compares element-wise |
| An ORM building `WHERE password IN (...)` from an array | The database does the iteration |
| A validation layer that checks *presence* but not *type* | `password` is present, so validation passes |

The common factor is that the schema never asserted a scalar. A typed request object — a DTO with a `String password` field — makes every one of these impossible.

### The same flaw in other shapes

The array is the lab's form. The generalisation is *any construct that multiplies work inside one request*:

- **Repeated parameters** — `password=a&password=b&password=c`, where the parser produces a list.
- **GraphQL batching** — an array of mutations in one HTTP request, each a login attempt. This is common enough that batching limits are standard GraphQL hardening.
- **JSON-RPC or REST batch endpoints** — designed to carry many operations, and frequently exempted from per-request limits precisely because they are batches.
- **Nested objects** — `{"password":{"$ne":null}}`, which crosses into NoSQL injection territory but exploits the same missing type assertion.

Any endpoint offering batching needs its limits expressed in operations, not requests.

---

## Finding It

**1. Determine the content type the endpoint accepts.** JSON bodies are where this lives; form-encoded endpoints usually stringify and are less affected — though repeated parameters are still worth testing.

**2. Replace the password scalar with a two-element array**, one wrong value and your own correct one:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' \
  -H 'Content-Type: application/json' \
  -d '{"username":"'"$ME"'","password":["definitely-wrong","'"$MY_REAL_PASSWORD"'"]}' \
  https://target.example.com/login
```

Authentication succeeding proves the array is iterated. Test on your own account first — it is a clean, single-request confirmation that risks nothing.

**3. Watch the failure counter.** Send the array several times with only wrong values and confirm the lockout does not advance at the rate the guesses do. That gap *is* the finding.

**4. Try the other shapes** if the array is rejected: repeated parameters, nested objects, batched GraphQL mutations.

**5. Establish the practical limit.** How many elements does the endpoint accept before the body is rejected or the request times out? That number quantifies the impact and belongs in the report.

**6. Report the missing type constraint, not just the lockout bypass.** A schema that accepts an array where a string was intended is likely to accept one elsewhere — mass assignment, injection and denial of service all follow from the same gap.

> [!tip] Confirm on your own account first
> Sending `["wrong", "<your real password>"]` and getting authenticated is a one-request proof that costs nothing and touches nobody else's account. Do that before pointing a candidate list at a target.

---

## Exploitation

### Lab walkthrough — PortSwigger `broken-brute-force-protection-multiple-credentials-per-request`

**Goal:** log in as `carlos`, whose password is in the lab's candidate list. The lockout triggers after three failed requests.

1. Submit a login and observe that the request body is JSON:

   ```http
   POST /login HTTP/2
   Host: target-lab.web-security-academy.net
   Content-Type: application/json

   {"username":"carlos","password":"example"}
   ```

2. Send it to Repeater and replace the password string with an array of candidates:

   ```json
   {
     "username": "carlos",
     "password": [
       "123456", "password", "12345678", "qwerty",
       "123456789", "12345", "1234", "111111",
       "monkey", "letmein", "dragon", "baseball"
     ]
   }
   ```

   Use the lab's full candidate list rather than this excerpt — it is shown short here for readability, and the technique is unchanged at any length.

3. Send the request once. The response is a `302` redirect to `/my-account`, meaning one element matched.
4. Follow the redirect, or reload the account page in the browser with the resulting session cookie, to solve the lab.

Lab: <https://portswigger.net/web-security/authentication/password-based/lab-broken-brute-force-protection-multiple-credentials-per-request>

The lockout never fires. From its perspective, one request arrived.

---

## Impact

- **Complete neutralisation of brute-force protection**, without triggering it — the control reports healthy throughout.
- **Extreme efficiency.** A list that would take thousands of requests and days of pacing fits into a handful of requests and seconds.
- **Effectively invisible to volume-based monitoring.** Rules keyed on requests per second, failed logins per source, or lockouts triggered all read normal, because by their measure nothing unusual happened.
- **A missing type constraint with broader consequences.** The same permissive parsing invites mass assignment, NoSQL injection and denial of service through oversized payloads.
- **Resource exhaustion as a bonus.** Each element triggers a deliberately expensive KDF, so a large array is also an amplification primitive — one small request costing seconds of server CPU.

---

## Detection

Volume-based detection fails here by construction. The request count is tiny, the failure count is tiny, and the lockout metric reads zero. Detection has to look *inside* the request.

- **Credential verifications per request — the decisive metric.** Instrument the authentication function to count how many password comparisons a single HTTP request performs, and emit it. Anything above one has no legitimate explanation on a login endpoint, and this single counter detects every variant in this note — array, repeated parameter, batched mutation — without needing to know which was used.
- **Type mismatches in credential fields.** Log and alert when `password` or `username` arrives as an array, object or number rather than a string. Where schema validation exists it should reject these outright; where it does not, the type itself is the signature.
- **Request-body size on the login endpoint.** A login body is small and its size distribution is tight. A body carrying a hundred candidates is an obvious outlier, and this rule needs no application changes — the byte count is already in most access logs.
- **Server CPU or handler duration per login request.** A request performing a hundred Argon2 or bcrypt verifications takes orders of magnitude longer than one. Duration outliers on `/login` are a direct proxy for the multiplication, and they double as denial-of-service detection.
- **Success without preceding failures.** A source that authenticates as an account on its first observed request, with no failed attempts anywhere in the log, is either a normal user or someone who compressed all their failures into one request. Correlate with the size and duration signals above to separate the two.
- **Batch depth on any batching endpoint.** GraphQL, JSON-RPC and REST batch routes need operation-count limits and per-operation logging, or authentication attempts inside them are invisible.

> [!warning]
> **The metric that lies.** "Lockouts triggered" and "failed logins per hour" both read normal for the entire attack. A dashboard built on either will show a healthy authentication surface while every account with a weak password is being taken. Pair every volume metric with the per-request verification count above.

---

## Remediation

### 1. Enforce a scalar type at the schema — the fix that removes the class

Validate the request body against a schema that declares `password` and `username` as strings, and reject anything else before the handler runs. A typed DTO does this by construction:

```text
LoginRequest { username: string (maxLength 256), password: string (maxLength 256) }
→ anything else: 400, rejected before authentication logic is reached
```

### 2. Count verifications, not requests

Express the limit in credential comparisons. Increment the counter inside the verification function, so no request shape can multiply attempts without multiplying the count.

### 3. Fail closed on unexpected types

Where a framework coerces silently, add an explicit type assertion and treat a non-string credential as a failed attempt *and* a security event — it is never a client bug worth tolerating.

### 4. Limit batch depth everywhere

GraphQL query depth and batch size, JSON-RPC batch length, REST batch operation counts. Authentication inside a batch counts once per operation against the same limiter.

### 5. Cap credential field length

Bounded length prevents both oversized arrays and KDF-based resource exhaustion.

### 6. Alert on the shape, not the volume

Implement the per-request verification counter from the Detection section as a monitored metric with a threshold of one. It is a few lines of instrumentation and it is the only signal that fires during this attack.

---

## References

- [PortSwigger Web Security Academy — Broken brute-force protection, multiple credentials per request](https://portswigger.net/web-security/authentication/password-based/lab-broken-brute-force-protection-multiple-credentials-per-request)
- [OWASP WSTG — 4.4.3 Testing for Weak Lock Out Mechanism (WSTG-ATHN-03)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/03-Testing_for_Weak_Lock_Out_Mechanism)
- [OWASP Cheat Sheet — Input Validation](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [CWE-307 — Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html)
- [CWE-20 — Improper Input Validation](https://cwe.mitre.org/data/definitions/20.html)

---

## Related

- [[Brute-Force-Protection-Rate-Limiting]] — the four failure modes; this is "wrong unit".
- [[Broken-Brute-Force-Protection-IP-Block]] — the "resettable counter" failure.
- [[Password-brute-force-via-password-change]] — the "absent limiter" failure.
- [[Username-Enumeration-via-Response-Timing]] — the "wrong key" failure.
- [[User-role-can-be-modified-in-user-profile]] — the same missing type and field constraints, exploited for privilege escalation.
- [[NoSQL-Injection-in-Web-Applications]] — where a credential field accepting an object leads next.
- [[Testing-for-Weak-Password-Policy]] — why a short candidate list works at all.
- [[Authentication-Testing]] — the module model and the shared authentication log.
