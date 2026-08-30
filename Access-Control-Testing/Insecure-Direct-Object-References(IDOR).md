# Insecure Direct Object References (IDOR)

An IDOR is the failure to check *ownership*: the application takes an object identifier from the request, loads the object, and returns it without ever asking whether the caller is entitled to that particular record.

> [!warning] Authorised use only
> Proving an IDOR means retrieving another person's data. On a production system that is a real disclosure of real personal information, and iterating the identifier turns one disclosure into a bulk export. Test with accounts and records you created, stop at the minimum evidence that demonstrates the flaw, and never enumerate the identifier space on a live system to "measure impact" — the count is inferable from the identifier scheme without pulling the rows.

---

## Overview

IDOR entered the vocabulary as **A4 in the OWASP Top 10 2007**. It has not been a top-level category since 2017, when it was folded into Broken Access Control, and that reclassification is the most useful thing to know about it: **IDOR is not a vulnerability class of its own.** It is [CWE-639, *Authorization Bypass Through User-Controlled Key*](https://cwe.mitre.org/data/definitions/639.html) — one specific way of failing at [[Access-Control-Vulnerabilities-in-Web-Applications|access control]], namely at the object level.

The name causes two persistent misreadings worth clearing up before testing:

| Misreading | Why it is wrong |
| --- | --- |
| "*Direct* object reference means exposing a database primary key" | Exposing the key is not the flaw. Applications expose keys constantly and safely. The flaw is the missing ownership check behind it. |
| "Unguessable identifiers fix it" | They raise the cost of *discovery*, not of *access*. Once a GUID leaks — and applications leak them in author links, exports and API responses — the object is still served. See [[User-ID-controlled-by-request-parameter-with-unpredictable-user-IDs]]. |

In API testing the same flaw is called **BOLA** (Broken Object Level Authorization), ranked **API1 in the OWASP API Security Top 10**. IDOR and BOLA are the same bug; the API framing is more common now because APIs expose object references far more densely than server-rendered pages.

---

## How It Works

### The missing line

Almost every IDOR reduces to a two-step sequence with nothing between the steps:

```php
// VULNERABLE — resolves the object, never checks who is asking.
$id      = $_GET['id'];
$account = $db->query("SELECT * FROM accounts WHERE id = ?", [$id]);
render($account);

// The check that is absent:
//   if ($account->user_id !== $_SESSION['user_id']) { deny(); }
```

The developer's model was that `id` arrives from a link the application itself rendered, and the application only renders links to your own records. That is true of the browser and false of the attacker, who is not using the browser's links.

### Where the reference lives

The identifier is not always a query parameter, and testers who look only at query strings miss most of them:

| Location | Example |
| --- | --- |
| Query parameter | `GET /account?id=1001` |
| Path segment | `GET /api/v2/orders/4471` |
| Filename | `GET /download-transcript/2.txt` |
| Request body / JSON | `{"userId": 1001, "action": "view"}` |
| Cookie | `Cookie: acct=1001` |
| Custom header | `X-Account-Id: 1001` |
| Nested in a batch or GraphQL query | `{ user(id: 1002) { email } }` |

### Horizontal, and then vertical

Most IDORs are horizontal — same privilege level, someone else's record. They become vertical when the record you reach contains a credential or a role. [[User-ID-controlled-by-request-parameter-with-password-disclosure]] is the canonical chain: read the administrator's account page horizontally, recover the password rendered in it, log in vertically.

### Read, and also write

`GET /api/user/1002` disclosing a profile is the shape everyone tests. `POST /api/user/1002` *modifying* it is the same missing check on a state-changing route, and it is both more damaging and less frequently tested. Test the write path explicitly.

---

## Finding It

**1. Inventory every identifier the application shows you.** Browse the application as a normal user with the proxy recording, then extract every numeric, GUID, hash-like or filename token from paths, parameters, bodies and headers. That list is your test surface.

**2. Create two accounts at the same privilege level.** Without a second same-level account you cannot distinguish "the application let me read this" from "this was mine". This is the single most important scoping request for IDOR work.

**3. Note your own identifiers from account A, then request them as account B.** Change nothing but the session.

```bash
# Object belonging to account A, requested with account B's session.
curl -sS -o /dev/null -w '%{http_code} %{size_download}\n' \
  -H "Cookie: session=$SESSION_B" \
  https://target.example.com/api/user/1001
```

**4. Compare sizes, not just status codes.** A `302` to `/login` whose body still contains the record is a finding, not a block — that is exactly [[User-ID-Controlled-by-Request-Parameter-with-Data-Leakage-in-Redirect]]. Diff the response body against the same request made anonymously.

**5. Probe the identifier scheme before you sweep.** Sequential integers, short numbers and predictable filenames mean the space is walkable. Hashes and GUIDs mean you need a source — look at author links, `@mentions`, exports, autocomplete endpoints, error messages and any search or listing API that returns other users' records.

**6. Test the write and delete verbs on the same reference.** An endpoint that correctly denies `GET /api/user/1002` may accept `PATCH` on it, because the checks were written per-handler.

**7. Test the API behind the UI.** The mobile or SPA backend is frequently a thinner layer with fewer checks than the server-rendered route covering the same data.

> [!tip] Burp workflow
> Send the privileged request to Repeater and swap the session cookie for the low-privileged one — that is the whole test. For coverage across a recorded browse, [[Autorize-Burp-Suite-extension]] replays every request with a second identity and flags responses matching the original. Configure the low-privileged session once, browse as the high-privileged user, and read the verdict column.

---

## Exploitation

### Shape 1 — sequential identifier

Decrement or increment and observe. Where identifiers are dense and low, the whole space is reachable; the impact statement writes itself.

### Shape 2 — harvested identifier

The identifier is unguessable, so collect it instead of guessing it. Blog author links, `/api/users?search=`, profile pages, CSV exports and verbose errors all hand out GUIDs belonging to other people. See [[User-ID-controlled-by-request-parameter-with-unpredictable-user-IDs]].

### Shape 3 — static file reference

Files served from a predictable path with authorisation applied only to the page that links them. Transcripts, invoices, generated reports and uploaded attachments are the usual candidates, and they are often served by the web server directly, bypassing application middleware entirely.

### Lab walkthrough — PortSwigger `download-transcript`

A live-chat feature lets a user download a transcript of their own conversation. The transcript is served from a predictable, user-controllable path with no ownership check.

1. Open the live chat, send a message, then click **View transcript** and observe the request:

   ```http
   GET /download-transcript/2.txt HTTP/1.1
   Host: target-lab.web-security-academy.net
   Cookie: session=REDACTED
   ```

2. The filename is the object reference. Decrement it:

   ```http
   GET /download-transcript/1.txt HTTP/1.1
   Host: target-lab.web-security-academy.net
   Cookie: session=REDACTED
   ```

3. Transcript `1.txt` belongs to `carlos` and contains his password in plaintext — a horizontal read that has just become a vertical escalation.
4. Log in as `carlos` with the recovered credential to solve the lab.

Lab: <https://portswigger.net/web-security/access-control/lab-insecure-direct-object-references>

The lab compresses two real-world facts into one exercise: static files often sit outside the authorisation path entirely, and support transcripts are a place where secrets get typed in clear text.

---

## Impact

Impact scales with the identifier space, not with the single record you demonstrated:

- **Bulk personal-data disclosure** — a sequential ID on a user endpoint is an export of the user table, and should be reported as such.
- **Account takeover**, where the reachable record contains a password, reset token, API key or session identifier.
- **Cross-tenant compromise** in multi-tenant applications, where the object belongs to another customer organisation entirely.
- **Integrity loss** on the write variants — modifying or deleting records belonging to others.
- **Regulatory consequence**, since the records are personal data by definition. See [[Personally-Identifiable-Information-(PII)]].

---

## Detection

Successful IDOR generates **no errors**. The requests are well-formed, authenticated and return `200`. A defender watching for denials will never see it, which is why this class persists undetected for years.

### Access-breadth baselining — the signal that actually works

Model how many distinct objects each *role* touches in a window. A retail customer reads their own handful of orders; a support agent reads many customers' records legitimately. Alert when a principal's breadth departs from its role's baseline, not from a global threshold.

```sql
-- Principals reading far more distinct objects than their role's norm.
SELECT principal, role, COUNT(DISTINCT resource_id) AS objects
  FROM access_log
 WHERE action = 'order.read' AND ts > now() - interval '1 hour'
 GROUP BY principal, role
HAVING COUNT(DISTINCT resource_id) > 50;
```

### Ownership-mismatch logging

Log the resolved owner of every object access alongside the caller. Any record where `resource.owner != principal` and the principal holds no role granting cross-user access is either a legitimate support action or an IDOR — and both are worth seeing.

### Sequential-access patterns

Requests walking an identifier space in order, at machine cadence, from one session. Cheap to detect and near-zero false positive on customer-facing roles, though it misses targeted single-record access entirely.

### Denial bursts, where checks partially exist

Where some objects are protected and others are not, enumeration produces a run of `403`s punctuated by `200`s. The mixed pattern from one session across many identifiers is high signal.

> [!note]
> **What does not detect it.** DAST scanners cannot know which records belong to you, so IDOR is largely outside their reach. WAFs see a legitimate request to a legitimate endpoint with a legitimate value. Rate limiting slows a sweep but does nothing against a targeted read. Static analysis can help — a query on a user-supplied key with no ownership predicate is a greppable pattern — see [[Source-Code-Review-Methodology]].

---

## Remediation

### 1. Scope the query, do not check after the load

Make ownership part of the retrieval so there is no branch to forget:

```sql
-- Not: load by id, then compare owner in application code.
SELECT * FROM orders
 WHERE id = :id
   AND tenant_id = :session_tenant
   AND user_id  = :session_user;
```

Zero rows *is* the denial. This is the highest-value change because it removes the possibility of the check being omitted rather than relying on it being written.

### 2. Enforce centrally, at the object layer

A single authorisation point that every object access passes through — a policy object, a query scope, a repository method — so a new endpoint inherits enforcement instead of needing a developer to remember it.

### 3. Return the same response for "not yours" and "does not exist"

A `403` for other people's records and a `404` for absent ones is an existence oracle that maps the identifier space for free. Return `404` for both.

### 4. Use unguessable identifiers as defence in depth

Random UUIDv4 raises discovery cost and limits blast radius. Layer it on the ownership check; never substitute it. An identifier that appears in a public author link was never unguessable.

### 5. Cover the static-file path

Files served directly by the web server or a CDN bypass application middleware. Serve user documents through an authorising handler, or use short-lived signed URLs scoped to the owner.

### 6. Test ownership in CI

For each object-returning route, an automated test requests account A's object with account B's session and asserts denial. This is what stops the fix regressing.

---

## References

- [OWASP WSTG — 4.5.4 Testing for Insecure Direct Object References (WSTG-ATHZ-04)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References)
- [OWASP Cheat Sheet — Insecure Direct Object Reference Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)
- [OWASP API Security Top 10 — API1:2023 Broken Object Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)
- [PortSwigger Web Security Academy — Insecure direct object references](https://portswigger.net/web-security/access-control/idor)
- [CWE-639 — Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
- [CWE-566 — Authorization Bypass Through User-Controlled SQL Primary Key](https://cwe.mitre.org/data/definitions/566.html)

---

## Related

- [[Access-Control-Vulnerabilities-in-Web-Applications]] — the parent model; IDOR is its object-level failure.
- [[User-ID-controlled-by-request-parameter]] — the canonical lab shape, a user id in the query string.
- [[User-ID-controlled-by-request-parameter-with-password-disclosure]] — horizontal read escalating to takeover.
- [[User-ID-Controlled-by-Request-Parameter-with-Data-Leakage-in-Redirect]] — the check that runs too late, leaking in a `302` body.
- [[User-ID-controlled-by-request-parameter-with-unpredictable-user-IDs]] — why GUIDs are not a control.
- [[Autorize-Burp-Suite-extension]] — automating the two-identity replay across recorded traffic.
- [[Source-Code-Review-Methodology]] — spotting key-driven queries with no ownership predicate in source.
- [[Personally-Identifiable-Information-(PII)]] — why the disclosed records carry regulatory weight.
- [[Web-Application-Penetration-Test]] — parent topic hub.
