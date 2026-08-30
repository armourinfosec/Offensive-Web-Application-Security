# JSON Interoperability Vulnerabilities

JSON looks like one format with one meaning, but every parser that reads it makes its own implementation choices on the handful of cases the spec leaves ambiguous — and when two components in the same request path use different parsers, those choices silently diverge into a vulnerability.

> [!warning] Authorized use only
> Several techniques on this page (business-logic bypass via quantity desync, privilege escalation via truncated role names) demonstrate real impact against production-shaped applications. Test only systems you own or have explicit written authorization to test, and treat any confirmed parser-differential finding as a business-logic bug requiring the same care as an authentication bypass.

---

## Overview

Jake Miller (Bishop Fox, February 2021) tested 49 JSON parsers across 10 languages against the handful of places the JSON specification (RFC 8259) is deliberately silent or permissive, and found that parsers routinely disagree with each other on exactly those points. The vulnerability class this produces is not "the parser is broken" — every parser reviewed does something defensible with malformed or edge-case input — it is that **two different components in one request path, each individually correct, disagree about what a single JSON document means**, and an attacker who controls that document can make component A validate one interpretation while component B acts on another.

This is the same "parser differential" shape as HTTP request smuggling or SSRF filter bypass, applied to a data format instead of a wire protocol: find a value that means one thing to the validating component and another thing to the consuming component, and the gap between those two meanings is the attack surface.

Four categories of divergence recur across the tested parsers:

- **Duplicate-key precedence.** RFC 8259 does not mandate a resolution rule for repeated keys, so parsers split between first-key-wins, last-key-wins, and outright rejection.
- **Key collision via corruption.** A truncated string, an unpaired UTF-16 surrogate, or a stray backslash before the closing quote can make two syntactically different keys collide into the same key once decoded — or vice versa.
- **Number handling divergence.** Extremely long integers, numbers at or beyond the IEEE-754 double range, and exponential notation (`1.0e4096`) are parsed into wildly different values — `Infinity`, `0`, a rounded approximation, or a wrapped/overflowed integer — depending on the target language's native number type.
- **Serialize/deserialize mismatch.** A value that a lookup function resolves one way can re-`toString()` a different way, so a value that passed validation is not the value that gets acted on downstream.

You should already be comfortable reading raw JSON byte-for-byte (not just through a pretty-printer) and know your target stack's exact parser and version, because every finding on this page is parser-specific rather than JSON-generic.

---

## Duplicate-key precedence

RFC 8259 states only that "the names within an object SHOULD be unique" — SHOULD, not MUST — which leaves every parser free to pick its own resolution rule when a document contains the same key twice:

```json
{"role": "user", "role": "admin"}
```

- **First-key-wins** parsers resolve this to `role = "user"`.
- **Last-key-wins** parsers (the majority observed) resolve it to `role = "admin"`.
- A minority reject the document outright as malformed.

The attack shape: submit a document with a duplicate key to two components that use *different* parsers on the same request — for example, a validating API gateway using a first-key-wins parser and the backend service using a last-key-wins parser (or the reverse). The gateway validates against the value it resolves to; the backend acts on the other value. Neither component is "wrong" in isolation.

**Business-logic case study — cart/payments quantity desync.** A shopping-cart validation layer parsing `{"item":"A","qty":1,"qty":-1}` with a first-key-wins parser sees `qty: 1` and approves the order as legitimate. The payments/fulfillment service, using a last-key-wins parser, resolves the same JSON body to `qty: -1` and processes a negative quantity — in an application that credits the account for a negative purchase, this becomes a direct monetary exploit reached entirely through key-order manipulation, with no traditional injection payload involved.

---

## Key collision via corruption

Several corruption techniques make two keys that look different collide into the same decoded key, or make one key silently disappear:

- **Truncation.** A string value or key deliberately cut short by a length limit enforced by one component but not another can leave a key partially formed in a way that collides with a different, shorter key once the truncated component finishes decoding.
- **Unpaired UTF-16 surrogate.** A key such as `"superadmin\ud888"` contains a high surrogate with no matching low surrogate — not valid UTF-16 on its own. Parsers disagree on how to handle it: some reject the document, some substitute a replacement character, and some silently **drop the invalid surrogate and everything the parser considers unparseable after it**, collapsing the key back down to the clean string `"superadmin"`.
- **Stray backslash before the closing quote.** A backslash placed immediately before what looks like the terminating `"` of a string can, in a lenient parser, consume that quote as an escaped character rather than ending the string — extending the string (and therefore the key or value boundary) further than the strict reading would.

**Privilege-escalation case study.** An application accepts a role name at registration and stores `"superadmin\ud888"` — a value a strict validating parser rejects or treats as distinct from the real, protected `"superadmin"` role, so the registration check passes it through as "just another unprivileged custom role name." A different component later reads the same stored value with a lenient parser that silently drops the unpaired surrogate, resolving the role to the literal, protected string `superadmin` — and grants the corresponding privileges. The registration-time validator and the authorization-time consumer disagree about whether the submitted string *is* the protected role name, and the attacker wins that disagreement by construction.

---

## Number handling divergence

JSON's number grammar has no upper bound and no fixed representation — it is text, and each language maps that text onto its own native numeric type. Tested divergences include:

- **Long integer strings** (e.g. 96 repeated `9` digits) parse into different results depending on whether the target language has arbitrary-precision integers (Python), a 64-bit integer ceiling that silently wraps or saturates, or coerces everything through a double-precision float.
- **`1.0e4096`** — a syntactically valid exponential number that is nonetheless astronomically larger than any IEEE-754 double can represent — was observed to resolve to `Infinity` in some parsers, `0` in others, a rounded finite approximation in a third group, and an overflow-wrapped integer in a fourth, all from the exact same input bytes.

Any application that uses a JSON number as a security-relevant value — a price, a permission bitmask, an expiry timestamp — and passes it between two components with different numeric-overflow behaviour inherits this divergence as a business-logic bug.

---

## Serialize/deserialize mismatch and binary formats

A subtler divergence: a value that a lookup function resolves correctly on the way in can re-serialize (`.toString()`, re-encode) to something different on the way out, so the value an access-control check validated is not byte-identical to the value that ultimately reaches a sink. This matters whenever a value round-trips through more than one parse/serialize boundary in a request pipeline — each boundary is another opportunity for the canonical form to drift.

The same class of bug is not limited to text JSON. **BSON and MessagePack**, both binary superset-of-JSON formats used heavily in MongoDB drivers and RPC frameworks respectively, are vulnerable to an analogous **byte-swap trick**, but the manipulation is narrower than it sounds: length-prefix and type-tag bytes are left untouched. Instead, an already-encoded document's key-string bytes are substituted in place for a same-byte-length key from elsewhere in the same document — an "ABI-compatible" replace, in the source's own phrasing — so the framing stays valid without any header re-encoding. This produces a binary document with a duplicate key that the serializer itself would refuse to emit (Bishop Fox demonstrated it packing a dict with the four-byte keys `test` and `four`, then hand-swapping `four`'s bytes for `test`'s in the encoded output). Fed to a different deserializer, that duplicate-key document reproduces the same "one document, two meanings" problem documented for text JSON above — the author reports it working against BSON, MessagePack, UBJSON, and CBOR, while noting BSON's own spec makes a more explicit attempt to define duplicate-key handling than the others.

---

## Trailing-garbage bodies as a CORS/CSRF vector

Browsers restrict cross-origin `fetch`/`XHR` requests with a `Content-Type: application/json` body to a CORS preflight, because JSON is not a "simple" content type under the Fetch spec. But several server-side JSON parsers will happily parse the *leading* well-formed JSON object in a request body and silently ignore trailing bytes after it. Combining that leniency with a body whose `Content-Type` is declared as `text/plain` (a simple-request type that skips CORS preflight) but whose body content still parses as valid JSON up to a trailing garbage suffix lets an attacker submit a cross-site request that satisfies the browser's simple-request rules while still being accepted as a well-formed JSON API call server-side — a CSRF path into JSON-only endpoints that developers commonly assume are CORS-protected by construction because "browsers won't send JSON cross-origin without a preflight."

---

## Tooling

Bishop Fox released a companion lab set covering the duplicate-key, surrogate-truncation, and number-divergence scenarios described above:

```bash
git clone https://github.com/BishopFox/json-interop-vuln-labs
```

Use it to reproduce the cart-quantity-desync and role-name-truncation scenarios locally against real parser pairs before attempting to fingerprint an unknown target's parser combination.

---

## Impact

| Outcome | Mechanism | Typical severity |
| :-- | :-- | :-- |
| Business-logic bypass (pricing, quantity, discount) | Duplicate-key precedence disagreement between validating and consuming components | High |
| Privilege escalation | Unpaired-surrogate or truncation-based key collision resolving to a protected value | Critical |
| Authentication/authorization bypass | Any value an access-control check parses differently from the component that acts on it | Critical |
| Numeric overflow / underflow business-logic bug | Divergent handling of out-of-range or malformed numeric literals | Medium–High |
| CSRF into a JSON-only endpoint | Trailing-garbage body satisfying simple-request CORS rules while still parsing server-side | Medium–High |
| Cache or object-store corruption | BSON/MessagePack byte-swap via same-length key-string substitution | Medium |

---

## Detection

- **Fingerprint every JSON parser in the request path, not just the one at the edge.** A WAF, an API gateway, an application framework, and a backend service can each carry a different JSON library; find out which by feeding a duplicate-key document and observing which value each component acts on.
- **Fuzz with duplicate keys, unpaired surrogates, and boundary numbers as a matter of course** on any endpoint that reads a JSON body and forwards a subset of it — or a derived decision — to another component.
- **Treat any parser-behaviour divergence between two components as a finding in its own right**, even before you have chained it to a concrete business-logic bypass — the divergence is the root cause, and the exploit is just the first business-logic sink you find that touches it.
- **Watch for logic tied to a role name, price, or quantity that differs between a validation log entry and the value that was actually charged, granted, or stored** — this is the retrospective signature of a duplicate-key or truncation bug that already fired.

---

## Remediation

1. **Standardize on one JSON parser and one parser configuration across every component in a request path.** This eliminates the entire class at the root — there is no divergence to exploit when there is only one interpretation.
2. **Reject documents containing duplicate keys outright**, rather than picking a resolution rule. Most mature parsers offer a strict mode for this; enable it everywhere.
3. **Reject malformed Unicode — unpaired surrogates, invalid UTF-8 sequences — instead of silently substituting or dropping it.** A parser that fails loudly on `\ud888` with no matching low surrogate cannot be used to smuggle a truncated identity value.
4. **Validate numeric values against explicit range and precision bounds appropriate to the field**, rather than trusting the language's default numeric coercion — a permission bitmask or a monetary amount should never be allowed to reach `Infinity` or silently wrap.
5. **Do not rely on `Content-Type` alone to gate CSRF protection.** Require and validate a CSRF token, or a custom header that cannot be set by a simple cross-origin request, on every state-changing JSON endpoint regardless of whether the body "looks like" it needs a CORS preflight.
6. **Re-validate the final, resolved value immediately before it is acted on**, not only the value as first received — this closes the gap between what a validator saw and what a downstream consumer resolves to, even when the two use different parsers.

---

## References

- Jake Miller (Bishop Fox) — JSON Interoperability Vulnerabilities — <https://bishopfox.com/blog/json-interoperability-vulnerabilities>
- BishopFox/json-interop-vuln-labs — <https://github.com/BishopFox/json-interop-vuln-labs>
- RFC 8259 — The JavaScript Object Notation (JSON) Data Interchange Format — <https://www.rfc-editor.org/rfc/rfc8259>
- OWASP — Server Side Request Forgery Prevention Cheat Sheet (parser-differential background reading) — <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>
- CWE-20 — Improper Input Validation — <https://cwe.mitre.org/data/definitions/20.html>

---

## Related

- [[HTTP-Request-Smuggling]] — the same parser-differential root cause applied to HTTP framing instead of a JSON document.
- [[SSRF-Filter-Bypass]] — the validator/fetcher parser differential in URL parsing, the closest analogue to duplicate-key precedence.
- [[Insecure-Deserialization-Chains]] — a different failure mode of "the same bytes, two meanings," at the object-graph level.
- [[NoSQL-Injection-in-Web-Applications]] — MongoDB's document-shaped query language and the parsing quirks (`parse_str`, `qs`) that also turn form input into unexpected structure.
- [[Server-Side-Attacks/Readme|Server-Side Attacks]] — module hub.
