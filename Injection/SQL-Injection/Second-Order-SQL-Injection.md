# Second-Order SQL Injection

The payload goes in through one feature and detonates in another. It is stored safely, passes every test aimed at the input that stored it, and fires later when some unrelated code path reads it back and trusts it.

> [!warning] Authorised use only
> The stored payload executes against the database whenever the vulnerable read path runs — which may be minutes later, in a background job, or in an administrator's console rather than yours. That makes blast radius hard to predict and easy to underestimate. Test only against systems you are authorised to compromise, prefer inert proofs (a benign `SLEEP`, an OAST callback) over destructive ones, and record exactly what you stored and where, because you may not be present when it triggers.

---

## Overview

Ordinary SQL injection is a straight line: input arrives, reaches a query, executes. Second-order injection breaks that line into two disconnected halves:

```text
STORE  (request 1)   registration stores  username = admin'--   ← parameterised, SAFE
   … time passes; a different request, a different handler, maybe a different user …
USE    (request 2)   password-reset reads that username and concatenates it   ← INJECTION
```

The reason it matters out of proportion to how often it is taught: **it defeats the way people test.** A tester submits a payload, watches the immediate response, sees nothing, and marks the field safe — correctly, because the *store* was safe. The vulnerability lives in a read path they were not looking at, triggered by input the application now regards as its own trusted data rather than as user input.

This is why parameterising "the inputs" is not enough. The dangerous data is already inside the database, wearing the application's own colours.

Classification: [CWE-89](https://cwe.mitre.org/data/definitions/89.html) *SQL Injection*; the *stored-then-reused* mechanism is a form of [CWE-20](https://cwe.mitre.org/data/definitions/20.html) *Improper Input Validation* combined with a trust-boundary error — the application treats retrieved data as trusted because it came from the database. Tested under `WSTG-INPV-05`.

---

## How It Works

### The two halves, and why each looks innocent

```php
// HALF 1 — registration. Parameterised. Genuinely safe. Stores the literal string.
$stmt = $pdo->prepare('INSERT INTO users (username, pw_hash) VALUES (?, ?)');
$stmt->execute([$_POST['username'], $hash]);      // username = "admin'-- "

// HALF 2 — a later feature that reads the stored username and TRUSTS it.
$u = $pdo->query("SELECT id FROM users WHERE username = '$username'")->fetch();
//                                                        ^^^^^^^^^ from the DB,
//   concatenated because "it's our own data" — but it was the attacker's input
```

Half 1 is textbook-correct and a reviewer looking at it moves on. Half 2 concatenates a variable whose provenance the reviewer cannot see from that line alone — it *looks* like an internal identifier. The bug is the join between them, which no single file shows.

### Where the reuse happens

The read path that reintroduces the data is usually a feature written by someone else, later, who assumed the value was clean because it came from the database:

| Stored via | Reused unsafely in |
| --- | --- |
| Registration username | Password reset, profile lookup, "welcome back" query |
| Profile / display name | Admin user-search, audit-log query, reporting |
| A support-ticket subject | An internal triage dashboard |
| An address or comment field | A batch job, an export, an analytics query |
| An HTTP header logged to a table | A log-viewer that queries by that column |

Administrative and back-office read paths are the highest-value targets, because they run with more privilege and are exactly the code least likely to have been tested against hostile *stored* data.

### Why sanitising on input does not save you

A common half-fix is to escape or reject dangerous characters at storage time. It fails for two reasons. First, an escaped value is often *unescaped* on retrieval and then concatenated, so the escaping is undone before the dangerous use. Second, the correct payload may contain no characters the input filter looks for, because the injection context on the read side differs from anything the storage side anticipated. The only durable fix is parameterising the *read*, which is treated below.

---

## Finding It

Second-order injection is the hardest SQLi variant to find by black-box testing, precisely because store and trigger are decoupled. The method is to **seed, then hunt**.

**1. Seed every writable field with a tracked payload.** Register accounts, set profile fields, file tickets, submit comments — each carrying a distinct, benign, identifiable marker that is also a live SQL payload:

```text
username:   z1'||(SELECT '')||'    ← inert but breaks a naive concatenation
display:    z2'-- z2
comment:    z3'; SELECT 1 -- z3
```

Keep a table of *which marker went into which field*, so that when something breaks later you know the source.

**2. Then exercise every read path** — log in, reset a password, view profiles, run searches, open admin and reporting screens, trigger exports and background jobs. You are looking for the marker causing an error or an anomaly somewhere it was not entered.

**3. Prefer time-based proof, because the trigger may be out of band.** A stored `SLEEP(5)` that delays an *administrator's* dashboard, or a background report, confirms the vulnerability even when you never see the response yourself:

```text
username stored as:   admin'||(SELECT CASE WHEN (1=1) THEN pg_sleep(5) ELSE '' END)||'
```

**4. Use an OAST callback for the fully-blind case.** Where the trigger runs somewhere you have no visibility, a stored payload that makes the database perform a DNS or HTTP lookup proves execution asynchronously — see [[Out-of-Band-SQL-Injection-(OOB-SQLi)]]. This is often the *only* way to confirm a trigger in a batch job or an admin-only path.

**5. White-box is dramatically faster.** Source access turns this from a needle-in-a-haystack hunt into a search: find every query that concatenates a value **read from the database** rather than taken from the current request. [[Source-to-Sink-Taint-Tracing]] with the database as the *source* is the exact technique — most taint analysis models user input as the source and misses this entirely, so tell the tool the tables are tainted.

**6. Watch for the delayed and third-party trigger.** The response to *your* request is often clean; the effect appears in another user's session, a scheduled job, or an admin tool. Treat "no immediate response" as inconclusive, never as safe.

> [!tip] The mental model that finds it
> Stop thinking "is this input sanitised?" and start thinking "where does this value go *next time*?" Every field you can write is a delivery mechanism; the vulnerability is wherever the application later reads it back and forgets where it came from.

---

## Exploitation

The exploitation *techniques* are ordinary SQL injection — union, boolean, time-based, error-based — applied at the read site. What is specific to second-order is the **delivery**: the payload must survive storage intact and arrive at the sink in a usable form.

- **Match the payload to the read context, not the write context.** The quoting, comment syntax and concatenation operator that matter are the ones at the *reuse* site. Fingerprint the engine ([[SQLi-DBMS-Fingerprinting]]) from whatever the read path reveals.
- **Account for round-tripping.** If the value is HTML-encoded, trimmed, case-folded or length-limited between store and use, craft the payload to survive that transformation and still be valid SQL when it lands.
- **Escalate exactly as first-order.** Once the read path executes attacker SQL, everything the module covers applies — [[Using-information_schema-for-SQL-Injection|enumeration]], data extraction, and where privilege allows, [[PostgreSQL-Command-Execution|command execution]] or [[Dumping-Data-Injection|file write]].

### PortSwigger reference

The Web Security Academy's *"SQL injection vulnerabilities"* material includes the second-order case: a username set at registration, then reused unsafely in a later query. The lesson it teaches is exactly the seed-then-trigger split above.

---

## Impact

- **Full SQL injection impact**, reached through a field everyone believed was safe — data disclosure, modification, authentication bypass, and host compromise where privilege permits.
- **Execution in a higher-privileged context.** The trigger frequently lives in an administrative or reporting query running as a more privileged database role than the attacker's own session, so the payload lands with elevated reach.
- **Delayed and deniable.** Store and detonation are separated in time and often in user, which frustrates incident response — the malicious *input* event and the malicious *effect* event look unrelated in the logs.
- **Evades input-focused defences.** WAFs, input validation and per-endpoint testing all watch the request that *stores* the payload, where nothing bad happens.

---

## Detection

The store is silent and the trigger is where the damage happens, so detection has to watch the read side and the database, not the input.

- **Query-shape anomalies at the database tier — the decisive rule.** The reuse query has a fixed template; a stored payload deforms it — extra boolean terms, a truncating comment, a `UNION`, a `pg_sleep`. Logging the prepared-statement identifier (or the parsed statement shape) and alerting on any statement issued outside the known set catches the detonation regardless of which stored field delivered it. This is the same instrumentation that catches first-order injection, and it is the one that works here because it watches the sink.
- **SQL metacharacters in *stored* data, evaluated at read time.** You cannot reliably catch these at input (legitimate names contain apostrophes; `O'Brien` is real), but a monitoring query over stored columns for `--`, `/*`, `UNION`, `SLEEP`, `pg_sleep`, `||(SELECT` surfaces seeded payloads sitting in the database waiting to fire. Run it as a periodic hunt, not an input filter.
- **Database errors from read paths that never take user input directly.** An admin search or a nightly report throwing SQL syntax errors, when its only inputs are "internal" database values, means one of those values is hostile. A rising error rate on a back-office query is a strong signal precisely because that code is not supposed to see attacker data.
- **Deliberate-delay signatures on internal queries.** A reporting or admin query whose duration jumps to a round number of seconds is a stored time-based payload detonating — the [[Time-based-Blind-SQL-Injection|time-based]] signature, appearing where no user is directly interacting.
- **Outbound connections from the database triggered by internal jobs.** A stored [[Out-of-Band-SQL-Injection-(OOB-SQLi)|OAST]] payload makes the database resolve an external name when the batch job runs. DNS egress from the database segment, correlated with a scheduled task rather than a user request, is the blind-trigger signature.

> [!note]
> **Why input monitoring misses it.** Every rule that fires on the storing request sees a well-formed submission with, at most, an apostrophe in a name field — indistinguishable from a real `O'Brien`. The signal exists only at the moment of reuse, which is why the detection above lives at the database and on the read paths, never on the input.

---

## Remediation

### 1. Parameterise the read, not just the write — the fix that removes the class

The correction people reach for is to sanitise input harder. It does not work, because the dangerous use is downstream. Every query must use parameters **regardless of where its values came from**, including values read back from the database:

```php
// The value came from the DB, and it is STILL bound, never concatenated.
$stmt = $pdo->prepare('SELECT id FROM users WHERE username = ?');
$stmt->execute([$storedUsername]);
```

### 2. Treat retrieved data as untrusted

The trust-boundary error is believing that "it came from our database" means "it is safe". Data is only as trustworthy as its *original* source, and much of what is in the database originally came from users. Parameterise on the way out with the same discipline as on the way in.

### 3. Use an ORM or query builder consistently

Consistency is the whole point. A single hand-written concatenated query on a read path reintroduces the class, so the value of an ORM here is that it makes the safe path the default everywhere, including the back-office code nobody revisits.

### 4. Least privilege at the database role

So that even a successful second-order injection — often landing in a higher-privileged admin query — is bounded to data rather than escalating to the host. See the privilege discussion in [[PostgreSQL-Command-Execution]].

### 5. Hunt stored payloads and instrument the sinks

Run the periodic stored-metacharacter query from the Detection section, and add query-shape monitoring to read paths, so a payload already sitting in the database is found before it detonates.

### 6. Review read paths specifically

In code review, audit every query that consumes a value read from storage, not only queries that consume request parameters. The reviewer's instinct to relax at "it's our own data" is exactly where this bug survives.

---

## References

- [PortSwigger Web Security Academy — SQL injection (second-order / stored)](https://portswigger.net/web-security/sql-injection)
- [OWASP WSTG — 4.9.5 Testing for SQL Injection (WSTG-INPV-05)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection)
- [OWASP Cheat Sheet — SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [CWE-89 — Improper Neutralization of Special Elements used in an SQL Command](https://cwe.mitre.org/data/definitions/89.html)
- [CWE-20 — Improper Input Validation](https://cwe.mitre.org/data/definitions/20.html)

---

## Related

- [[SQL-Injection(SQLi)]] — the base technique this is a delivery variant of.
- [[Types-of--SQL-Injections(SQLi)]] — where second-order sits in the taxonomy.
- [[Authentication-Bypass-SQL-Injection]] — a frequent reuse site, when a stored username is read back into a login query.
- [[Time-based-Blind-SQL-Injection]] — the proof technique for a trigger you cannot see.
- [[Out-of-Band-SQL-Injection-(OOB-SQLi)]] — the OAST proof for a fully-blind, out-of-band trigger.
- [[Using-information_schema-for-SQL-Injection]] — enumeration once the read path executes your SQL.
- [[PostgreSQL-Command-Execution]] — escalation when the reuse query runs as a privileged role.
- [[Source-to-Sink-Taint-Tracing]] — the white-box method, with the database modelled as the taint source.
- [[Injection/Readme|Injection Attacks]] — the module hub.
