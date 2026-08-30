# GraphQL Security Testing

GraphQL collapses a REST API's many routes into one endpoint whose behaviour is decided entirely by the request body, and the WSTG test case for it carries two different IDs depending on which version of the guide you are quoting.

> [!warning] Authorized use only
> Everything below assumes **written permission** to test the target. A single GraphQL request can traverse an entire object graph, a batched or aliased mutation can create, modify or delete hundreds of real records in one HTTP transaction, and a nested query can exhaust a database with a 200-byte payload. Agree scope and a stop signal before you send the first mutation, and rehearse on a lab target rather than a live service.

---

## Overview

`WSTG-APIT-01` and `WSTG-APIT-99` name the **same test case — Testing GraphQL — under two different IDs**, and the collision is worth stating precisely because a bare `WSTG-APIT-01` citation is now version-ambiguous:

- In the **stable v4.2 release**, `WSTG-APIT-01` *is* Testing GraphQL — it was the only case in the API Testing category at the time.
- In **v5.0-dev**, GraphQL was **renumbered to `WSTG-APIT-99`**, and the vacated `APIT-01` slot was reassigned to a new case, *API Reconnaissance* (`01-API_Reconnaissance.md`). The category now also carries `APIT-02` Broken Object Level Authorization, `APIT-03` Excessive Data Exposure and `APIT-04` Broken Function Level Authorization, none of which existed in v4.2.

Verified directly against the OWASP/wstg repository: the `document/4-Web_Application_Security_Testing/12-API_Testing/` directory on the `master` (dev) branch contains `01-API_Reconnaissance.md` and `99-Testing_GraphQL.md` as separate files, while the published v4.2 site serves GraphQL at `.../12-API_Testing/01-Testing_GraphQL`. So: if a report or a checklist you're handed says `WSTG-APIT-01`, check which WSTG version it was written against before assuming it means GraphQL.

The two versions' content also differs, not just the number. The v4.2 case covers introspection, authorization, injection, DoS-by-nesting and batching. The v5.0-dev case keeps all of that and adds two sections: **field-suggestion-based schema recovery** (introspection can be off and the schema still leaks) and **alias-based bypass of naive query denylists**. Both are covered below, sourced from the dev-branch page.

---

## What the WSTG test case actually checks

OWASP's stated objectives are to confirm a secure, production-ready configuration is deployed, validate every input field against the usual injection classes, and verify that access control is enforced per-field rather than assumed. In practice that expands to nine areas; this note walks each one at WSTG-case depth and points to the sibling course's `GraphQL-Security/` module for the exploitation mechanics, so as not to re-derive material that already has a dedicated note there.

| WSTG step | What it checks | Deep-dive note |
| --- | --- | --- |
| Introspection queries | Whether the reflective schema query (`__schema`, `__type`) is reachable | GraphQL-Introspection |
| Field suggestions (v5.0-dev addition) | Whether "Did you mean…?" validation errors leak field names when introspection is off | GraphQL-Field-Suggestion |
| Authorization | Whether each **resolver** enforces access control, not just the top-level query | GraphQL-Authorization-Flaws |
| Injection | Whether arguments reach SQL, NoSQL, OS command or SSRF sinks unsanitised | GraphQL-Injection |
| DoS via nested/cyclic queries | Whether query depth and complexity are bounded | GraphQL-Denial-of-Service |
| Batching and aliasing | Whether request-counting controls (rate limits, WAF rules, lockouts) survive many operations in one HTTP call | GraphQL-Batching-and-Aliasing |
| Alias-based denylist bypass (v5.0-dev addition) | Whether a naive string/regex query filter can be defeated by renaming the field with an alias | GraphQL-Batching-and-Aliasing, GraphQL-Authorization-Flaws |
| Detailed error messages | Whether fuzzed input triggers verbose errors that leak internals | GraphQL-Injection |
| Exposure of the underlying API | Whether GraphQL is a thin, unauthenticated proxy in front of a legacy REST/RPC layer | GraphQL |

The sibling course's `[[GraphQL]]` note is the architectural primer this one assumes — schema, resolvers, the operation types, and why REST-era controls (path-based auth, per-endpoint rate limits) break against a single `POST /graphql` route. Read it first if the resolver-per-field model is unfamiliar.

---

## Introspection: what disabling it does and does not buy

Because introspection is the first thing every GraphQL checklist mentions, it is worth being precise about its actual security value.

**What disabling introspection buys you:** it removes the single cheapest reconnaissance path. Without it, an attacker cannot send the standard `IntrospectionQuery` document and receive the complete type system — every query, mutation, subscription, argument and enum — in one response. That closes off automated schema-driven tooling (GraphQL Voyager, InQL's auto-scan mode) that expects introspection to be live.

**What it does not buy you:**

- **Field suggestions are a separate control.** `graphql-js` — and everything built on it, including Apollo Server, Express GraphQL and GraphQL Yoga — computes a lexical-distance "Did you mean…?" hint on any validation failure by default, whether or not introspection is enabled. Sending a deliberately misspelled field name (`userss`) returns an error naming the real field (`users`). Tools such as Clairvoyance drive this at scale, cycling through wordlists of candidate field and type names until most of the schema is rebuilt from error text alone. Apollo Server's own documentation confirms the fix is a distinct setting — `hideSchemaDetailsFromClientErrors` (boolean, **default `false`**) — which the docs say Apollo "recommends enabling in production to avoid leaking information about your schema." With it off, `Cannot query field "help" on type "Query". Did you mean "hello"?`; with it on, the sentence stops after `"Query".`. A team that disabled introspection and stopped there has fixed one of two schema-disclosure channels.
- **It does nothing about authorization.** GraphQL enforces no permissions by default — the WSTG page is explicit that this is the application's job, resolver by resolver. A schema that is never disclosed can still have every mutation reachable to an unauthenticated caller; introspection controls *discoverability*, not *access*.
- **It does nothing about injection, batching, or query cost.** Those are independent controls (input validation, rate limiting keyed to operation count rather than request count, and depth/complexity limits) that exist whether or not the schema is public.
- **A determined attacker with client-side access does not need it anyway.** Any GraphQL client bundled into a web or mobile app already embeds the query and mutation names it uses; grepping the JavaScript bundle or decompiled APK recovers a working subset of the schema regardless of server-side introspection settings.

The practical framing for a report: disabling introspection is a defence-in-depth control against casual scanning, not a substitute for authorization and input validation, and it is frequently deployed alone under the mistaken belief that it hides the schema.

---

## How to test it

**1. Confirm the endpoint and probe introspection.**

```bash
# Minimal existence probe — most GraphQL servers reject non-JSON or malformed
# queries with a distinctive error shape rather than a generic 404/405.
curl -sS -X POST https://target.example.com/graphql \
  -H 'Content-Type: application/json' \
  -d '{"query":"{__typename}"}'

# If that resolves, try the root-operation-types probe before the full dump —
# it is a single field and tells you immediately whether mutations exist.
curl -sS -X POST https://target.example.com/graphql \
  -H 'Content-Type: application/json' \
  -d '{"query":"{__schema{queryType{name} mutationType{name} subscriptionType{name}}}"}'
```

If introspection is off, do not stop — move to the field-suggestion check in GraphQL-Field-Suggestion, which walks the two-request test (`unknownfield123` with introspection off, then a single-character misspelling of a real field) that tells you which of the two controls is actually in place.

**2. Check whether an in-browser IDE is reachable.** GraphiQL and GraphQL Playground both ship as convenience UIs on many frameworks and are commonly left enabled past staging; both can auto-generate documentation from a live schema without you having to hand-write an introspection query, and Playground additionally lets you set custom headers to compare what different privilege levels can see.

**3. Sweep for the authorization failures the sibling module documents in depth** — an object reached through a nested edge that the top-level query guards but a nested field does not, a mutation missing the check its equivalent query has, and identity taken from a request argument instead of the session. GraphQL-Authorization-Flaws gives the differential-testing method (same query, two accounts, compare) and a script to build the resolver coverage matrix from the schema.

**4. Probe batching and aliasing against whatever rate limit or lockout protects the sensitive mutation.** GraphQL-Batching-and-Aliasing gives the confirmation requests for both primitives and the method for proving the limiter counts HTTP requests rather than operations.

**5. Test whether a query filter is alias-blind.** If a WAF rule or an application-level denylist blocks `adminUsers {` as a literal string, prefixing the field with an arbitrary alias — `x: adminUsers { ... }` — still resolves the field, because the alias is purely a response-key rename at the GraphQL layer; the underlying field name the resolver executes is unchanged. Robust filters (substring search anywhere in the document, or AST-based parsing) are not fooled by this, so a positive result here specifically indicates a naive text-matching denylist.

---

## Impact

- **Complete API map for free**, when introspection or suggestions are live — every finding downstream (injection, authz, batching) becomes targeted rather than blind.
- **BOLA/BFLA at the scale of the whole object graph**, since a missing per-resolver check is reachable from every path that resolves to that type, not just the one the front end uses.
- **Rate limits, lockouts and WAF rules that silently stop working**, because they were built assuming one request equals one operation.
- **Database and CPU exhaustion from a single small request**, via nested or cyclic query structures the client — not the server — controls the depth of.
- **Query denylists that pass a manual test and fail in production**, if they match on literal field text and never account for aliases.

---

## Detection

- **Log full request bodies for `POST /graphql`**, not just the URL and status — the URL is identical on every request, so all discriminating information is in the body.
- **Alert on introspection queries from outside a CI/tooling allow-list** — `__schema` and `__type` in the query string are an unambiguous signal in a production log stream.
- **Track validation-error rate per client** — a burst of "Cannot query field" errors is the field-suggestion attack in progress, and it looks nothing like normal client traffic, which rarely mistypes field names at volume.
- **Log alias count and estimated complexity per operation**, not just the operation name — a document with 900 aliases of one mutation, or nesting six levels beyond what the front end ever sends, has an unmistakable shape that a name-only log cannot show. GraphQL-Batching-and-Aliasing and GraphQL-Denial-of-Service both cover the specific counters worth logging.

---

## Remediation

1. **Restrict introspection to non-production environments** — the standard first control, and the one every checklist names.
2. **Disable field-suggestion hints separately** — `hideSchemaDetailsFromClientErrors` on Apollo Server, or the equivalent setting on whichever `graphql-js`-based server is in use. Treat this as a distinct line item from introspection in a remediation plan, since fixing one does not fix the other.
3. **Enforce authorization per resolver**, not at a single middleware chokepoint keyed on operation name — aliases let a caller invoke any field under an arbitrary name, so name-based blocklists at the gateway are not a substitute for resolver-level checks. See GraphQL-Authorization-Flaws for the pattern.
4. **Bound query cost**: maximum depth, maximum computed complexity, and a query timeout, enforced server-side regardless of what the client requests.
5. **Rate-limit on operation count, not request count** — a limiter that increments once per HTTP call is blind to a batched or aliased document containing hundreds of operations.
6. **Validate scalar and custom-scalar arguments explicitly** — GraphQL provides no equivalent of a parameterised query for injection defence; the WSTG page points to the `graphql-constraint-directive` project for schema-level constraints, while noting it is not a complete solution on its own.
7. **Return generic error messages in production**, independent of the field-suggestion fix — verbose stack traces and configuration details in error responses are their own disclosure channel.

---

## References

- [OWASP WSTG v4.2 — 4.12.1 Testing GraphQL (WSTG-APIT-01)](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/12-API_Testing/01-Testing_GraphQL)
- [OWASP WSTG (dev) — 4.12.99 Testing GraphQL (WSTG-APIT-99)](https://raw.githubusercontent.com/OWASP/wstg/master/document/4-Web_Application_Security_Testing/12-API_Testing/99-Testing_GraphQL.md)
- [OWASP/wstg repository — `document/4-Web_Application_Security_Testing/12-API_Testing/`](https://github.com/OWASP/wstg/tree/master/document/4-Web_Application_Security_Testing/12-API_Testing) — directory listing confirming the `01-API_Reconnaissance.md` / `99-Testing_GraphQL.md` split
- [Apollo Server API docs — `hideSchemaDetailsFromClientErrors`](https://www.apollographql.com/docs/apollo-server/api/apollo-server)
- [GraphQL specification, October 2021 — §2.7 Field Alias](https://spec.graphql.org/October2021/#sec-Field-Alias)

---

## Related

- GraphQL — the schema/resolver/operation model this note assumes.
- GraphQL-Introspection — the full introspection mechanics, partial-introspection tricks, and what to do when it's blocked.
- GraphQL-Field-Suggestion — schema recovery via validation errors, including the existence oracle and Clairvoyance.
- GraphQL-Authorization-Flaws — the eight per-resolver authorization failure patterns and the coverage-matrix method.
- GraphQL-Batching-and-Aliasing — full mechanics of both primitives and every control they defeat.
- GraphQL-Denial-of-Service — depth, complexity, alias and fragment-cycle amplification in detail.
- GraphQL-Injection — resolver-as-sink mapping for SQL, NoSQL, OS command and SSRF.
- GraphQL-Tooling — nuclei, curl, httpie, mitmproxy and the Burp workflow for all of the above.
- [[Mass-Action-Abuse]] — the batch/bulk-endpoint case this note's batching material used to be filed under; still the right note for non-GraphQL bulk endpoints.
- [[Insecure-Direct-Object-References(IDOR)]] — `WSTG-APIT-02`, the v5.0-dev case now occupying part of the old `APIT-01` ground.
