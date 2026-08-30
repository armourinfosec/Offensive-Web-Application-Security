# ORM Leak Vulnerabilities

An ORM search or filter feature is designed so a user picks a *value*, but when the application also lets that user choose which *field* the value is compared against, the ORM becomes a boolean oracle over every column it can reach — and Alex Brown (elttam, December 2025) documented this as a vulnerability class in its own right, distinct from and, on modern engagements, now appearing more often than classic SQL injection.

> [!warning] Authorized use only
> These techniques extract passwords, salts, API tokens, password-reset tokens, and 2FA secrets from live applications through their own search/filter endpoints. Test only systems you own or have explicit written authorization to test.

---

## Overview

An **ORM Leak** exists whenever an application exposes a filter or search parameter that lets the caller control which model field is queried, not merely what value is matched against a fixed field. Because the response — its presence/absence of a result, its length, or its timing — differs depending on whether the filter condition matched, an attacker can walk that oracle character-by-character across any column the ORM can reach, including columns the endpoint was never meant to expose: password hashes, salts, API tokens, password-reset tokens, and 2FA secrets.

elttam's framing is deliberately library-agnostic: "the flaw does not depend on using [a] susceptible ORM such as Django, Prisma, or Beego" — it is a design pattern, not an implementation bug in any one project. The pattern recurs because developers correctly reach for an ORM to eliminate SQL injection, and in doing so implicitly trust that the ORM's own query-building surface is safe to expose directly to user input — forgetting that *which field is queryable* is itself a decision requiring an allowlist, separate from the SQL-safety guarantee the ORM already provides for the value.

**Directly susceptible ORMs** (a single line of vulnerable code is enough): **Django ORM** (dynamic lookup keys passed into `filter(**{key: value})`), **Prisma** (Node/TypeScript, object-based `where` syntax under user control), and **Beego ORM** (Go, deliberately modeled on Django's filter syntax, e.g. `qs.Filter("title__contains", search)`). **Susceptible only with additional glue code**: Entity Framework / ASP.NET OData (not inherently vulnerable, but trivially made so by a dynamic LINQ expression builder), ActiveRecord + the Ransack gem (Ruby — cited via Lukas Euler's prior research, which found Ransack "allowed filtering on all model attributes by default"), plus Sequelize, Strapi, and Directus.

---

## Exploitation techniques

### Field substitution in search parameters

The most direct form: an endpoint exposes a generic search parameter that maps directly onto an ORM filter expression. A benign request such as `GET /api/v2.0/users?q=email=~elttam.com` becomes an `email__icontains` filter server-side. Substituting a sensitive field name for `email` turns the same search box into a data-extraction primitive — no different syntax required, just a different field name in a parameter the application already trusted.

### Relational traversal

Django-style ORMs let a filter walk foreign-key relationships using a double-underscore path, e.g. `created_by__user__username__contains`. This lets an attacker pivot from an object they can legitimately list into secrets on a *connected* record the endpoint never intended to expose — and many-to-many relationships widen the reachable surface further, since a single filterable model can sit at the center of a large connected graph.

### Expression-parser abuse (deny-list bypass)

Beego's `parseExprs` function splits a filter key on `__` and, for non-relational fields, effectively lets the *trailing* segment win when interpreting the expression. A deny-list defense that checks only the first segment of the filter key — e.g. blocking `password__*` — is defeated by `email__password__startswith`, which the ORM resolves down to filtering on `password` despite the check passing on the (harmless-looking) first segment.

### Oracle channels beyond presence/absence

Beyond a simple "did I get a result" boolean, the research demonstrates several richer oracle channels: **response length differences**, **time-based blind extraction** (using their released tool `plormber`), and **error-based extraction via ReDoS payloads** against MySQL — turning a regex-capable filter operator into a side channel that leaks information through response latency rather than content.

### Logical operators as a fallback ("Commonly Overlooked Search Mechanism")

When an application disables the obviously dangerous string operators (`startswith`, `contains`), comparison operators — `gt`, `lt`, `>`, `<` — often remain enabled and are sufficient on their own to perform a binary-search character extraction against any field. elttam flags this explicitly as a mechanism defenders routinely miss when hardening a search endpoint, and reports having used it repeatedly across live engagements even after the "obvious" string operators were locked down.

### Type confusion (Prisma) — full authentication bypass

Where Prisma encodes filter operators as JSON objects rather than string suffixes, a handler that naively assumes a value like a password-reset token is always a plain string is vulnerable to sending a JSON object instead. Submitting `{"not": "..."}` where the code expects `resetToken: "<token>"` flips an equality comparison into a negation that matches *any* token except the literal string supplied — a full authentication-bypass primitive, conceptually the same operator-injection idea as classic NoSQL injection (see [[NoSQL-Injection-in-Web-Applications]]). Delivery vectors for the JSON object include a JSON request body, Express's extended URL-encoded body parser (still commonly enabled even on Express 5.x), and `cookie-parser`'s JSON-cookie support, where a cookie value like `resetToken=j:{"not":"E"}` deserializes directly into the dangerous object.

### Database collation caveats

Collation affects both feasibility and correctness of extraction. SQLite's `LIKE` operator is case-insensitive by default, so Django's `__startswith` loses case-sensitivity there while `__regex` preserves it — worth checking before assuming a technique transfers across database backends. For ordering-based (binary search) extraction, MSSQL's common default collation `SQL_Latin1_General_CP1_CI_AS` does not sort by raw byte value: symbols sort below alphanumerics and case-paired letters interleave (`AabBCc...`) rather than sorting all-uppercase-then-all-lowercase — a binary search built assuming ASCII ordering will silently produce wrong results against that collation unless corrected for its actual sort order.

---

## Real-world cases

**Harbor — CVE-2025-30086.** Harbor, a CNCF Graduate project (27k+ GitHub stars) and a component of VMware Tanzu Kubernetes, is built on Beego. elttam found the flaw via code search in under 20 minutes. Three successive patch rounds, two of which were bypassed:

| Version | Control added | Outcome |
| :-- | :-- | :-- |
| ≤ v2.12.2 | None | `q=email=~...` leaks arbitrary fields (requires user-list permission) |
| v2.13.0 | `filter:"false"` annotation on `Password`/`Salt` fields, checked against the first `__` segment | Bypassed — `email__password__startswith` reaches `password` via the Beego parser's trailing-segment resolution |
| v2.13.1-rc1 | Rejects more than one `__` occurrence in a filter key | Bypassed — Harbor's own fuzzy-match syntax (`=~`) appends `__icontains` server-side, so `email__password` alone still resolves to `password`, though case-sensitivity on `salt` is lost in the process |
| v2.14.0 | Second segment validated against a fixed operator allowlist (`__icontains`, `__in`, `__gte`, `__lte`, `__gt`, `__lt`, `__exact`) | Fixed |

The underlying Beego expression-parser flaw was reported to the Beego maintainers in May 2025; elttam states they "did not receive adequate response," and the parser bug remained present in Beego v2.3.8 at the time of publication — meaning any other application built on Beego's filter syntax should assume it inherits the same weakness unless it independently allowlists filter expressions.

**Other confirmed cases:** Strapi **CVE-2023-34235** (injecting a `WHERE` clause via a non-existent model field, itself a bypass of the earlier fix for **CVE-2023-22894**); Directus **CVE-2025-64748** (search functionality swept `token` and `tfa_secret` fields into the generated SQL); Label Studio **CVE-2023-47117** (traced to a dynamic `apply_filter` implementation, and specifically the case elttam's own Semgrep rule `django-orm-dynamic-lookup-variable-key` was written to catch).

**Entity Framework / OData engagement.** An `ODataConventionModelBuilder` implicitly pulled an unrelated `User` model into the exposed Entity Data Model purely because a registered `Article` model held a `CreatedBy` association to it — despite only `Article` being intentionally registered — and `$expand` then exposed the implicitly-included `User` data. The application's existing defenses (`AllowedQueryOptions.Filter` restrictions, `AllowedFunctions.None`) did not close this: filtering itself remained permitted, and disabling specific string functions was routed around using logical comparison operators instead — the same fallback technique described above.

---

## Tooling

- **`plormber`** — elttam's released tool for time-based blind extraction against ORM Leak oracles.
- **Semgrep rules** — elttam published detection rules covering Django, Prisma, Beego, and Entity Framework at `github.com/elttam/semgrep-rules`, including `django-orm-dynamic-lookup-variable-key`, the rule that flagged the Label Studio issue.

---

## Impact

| Outcome | Mechanism | Typical severity |
| :-- | :-- | :-- |
| Full authentication bypass | Type-confusion operator injection (Prisma `{"not": "..."}` against a token comparison) | Critical |
| Credential/secret disclosure (passwords, salts, tokens, 2FA secrets) | Field-substitution or relational-traversal extraction via a search/filter endpoint | Critical |
| Deny-list/annotation bypass reaching a "protected" field | Expression-parser trailing-segment resolution (Beego-style) | High |
| Cross-object / cross-user data disclosure | Foreign-key relational traversal beyond the endpoint's intended object | High |
| SQL injection via a filter-field escape | Non-existent-field injection into a generated `WHERE` clause (Strapi-style) | Critical |

---

## Detection

- **Enumerate every filter/search parameter an endpoint accepts and test whether the *field name itself* is attacker-controlled**, not only the value — this is the single question that determines whether the class applies at all.
- **Test relational traversal explicitly** by trying `__`-style (or equivalent) paths through every foreign-key relationship reachable from a filterable model, not just the model's own fields.
- **Retest any deny-list or field-annotation defense against the multi-segment trailing-resolution bypass** demonstrated against Beego/Harbor before trusting it — a fix that checks only the first segment of a compound filter key is not a fix.
- **Probe with comparison operators (`gt`, `lt`) even after `startswith`/`contains` are confirmed disabled** — this is the overlooked fallback channel elttam reports using repeatedly on engagements that believed themselves already hardened.
- **Send a JSON object where a string value is expected** on any comparison against a sensitive value (tokens, reset codes) in frameworks whose ORM/ODM encodes operators as objects, across all three delivery surfaces: JSON body, extended URL-encoded body, and JSON-encoded cookies.
- **Static analysis**: run elttam's Semgrep rule set against Django, Prisma, Beego, or Entity Framework codebases as a first pass to locate dynamic-lookup-key patterns before manual review.

---

## Remediation

1. **Allow-list queryable fields explicitly**, both which fields may be filtered and which operators may be applied to each — this is the fix that actually closed Harbor's bug (v2.14.0), after two rounds of deny-list patches were each bypassed.
2. **Validate the whole filter expression, not just a prefix or first segment.** Any check that inspects only part of a compound filter key inherits the trailing-segment-resolution bypass class demonstrated against Beego.
3. **Validate input types before they reach the ORM/ODM**, so a JSON object cannot masquerade as a string and smuggle in a comparison operator where a plain equality check was intended.
4. **For OData/Entity Framework, exclude sensitive properties from the Entity Data Model explicitly** (e.g. `IgnoreDataMember`) rather than relying on implicit model registration boundaries — recognizing this remains a deny-list posture with its own omission risk, and pair it with `AllowedFunctions`/`AllowedQueryOptions` restrictions that account for the logical-operator fallback.
5. **Treat search/filter feature code as a first-class review target**, not an ORM-safety afterthought — the vulnerability sits in which fields and operators a developer chose to expose, a decision the ORM itself cannot make safely on its own.
6. **Adopt a hybrid dynamic/static review methodology**: locate search and filter features by interacting with the running application, then read the query-construction code directly behind each one — elttam's own stated approach for finding these bugs efficiently across engagements.

---

## References

- Alex Brown (elttam) — ORM Leak: Leaking More Than You Joined For, December 2025 — <https://www.elttam.com/blog/leaking-more-than-you-joined-for/>
- elttam/semgrep-rules — <https://github.com/elttam/semgrep-rules>
- CVE-2025-30086 — Harbor Beego ORM filter bypass — <https://nvd.nist.gov/vuln/detail/CVE-2025-30086>
- CVE-2023-34235 / CVE-2023-22894 — Strapi ORM filter injection — <https://nvd.nist.gov/vuln/detail/CVE-2023-34235>
- CVE-2025-64748 — Directus ORM search field leak — <https://nvd.nist.gov/vuln/detail/CVE-2025-64748>
- CVE-2023-47117 — Label Studio dynamic filter injection — <https://nvd.nist.gov/vuln/detail/CVE-2023-47117>
- Lukas Euler — Ransacking your password reset tokens — <https://positive.security/blog/ransack-data-exfiltration>
- CWE-639 — Authorization Bypass Through User-Controlled Key — <https://cwe.mitre.org/data/definitions/639.html>

---

## Related

- [[NoSQL-Injection-in-Web-Applications]] — the operator-injection mechanism behind the Prisma type-confusion authentication bypass in this note.
- [[SQL-Injection(SQLi)]] — the class ORMs are adopted specifically to prevent, and whose extraction techniques (boolean/time-blind) this note's oracle channels closely mirror one layer up the abstraction.
- [[HTTP-Parameter-Pollution]] — another case where an application trusts request-controlled structure (which parameter/field wins) rather than only its value.
- [[Access-Control-Testing/Readme|Access Control Testing]] — the authorization-boundary discipline (allowlisting reachable fields/objects) that remediates this class at its root.
- [[Injection/Readme|Injection]] — module hub.
