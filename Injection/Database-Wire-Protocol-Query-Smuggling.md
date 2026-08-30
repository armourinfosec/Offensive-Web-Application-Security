# Database Wire Protocol Query Smuggling

Parameterized queries are the textbook fix for SQL injection because the database driver sends the query text and the user-supplied values as separate protocol messages — but that separation is only as solid as the length field the driver writes to mark where one message ends and the next begins, and Paul Gerste (Sonar, DEF CON 32, August 2024) showed that field can be made to lie.

> [!warning] Authorized use only
> This technique defeats parameterized queries — the standard SQL injection fix — in vulnerable driver versions, and the crafting process described below deliberately sends multi-gigabyte payloads that can degrade or crash a target. Test only systems you own, have explicit written authorization to test, or a disposable lab; never fire the payload-crafting technique in this note at a third-party system, since even a failed attempt is a resource-exhaustion event.

---

## Overview

James Kettle's HTTP request smuggling proved that two components disagreeing about where one HTTP request ends and the next begins is an exploitable primitive, not just a parsing curiosity. Paul Gerste's research generalizes the same question — "what marks a message boundary?" — to **binary, length-prefixed wire protocols**, specifically the ones database drivers use to talk to PostgreSQL and MongoDB. Where HTTP smuggling exploits *textual* boundary ambiguity (`chunked` vs `\tchunked`, `Content-Length` vs `Transfer-Encoding`), this research exploits a **length field with a fixed bit width** — and asks what happens when the true message length is larger than that field can represent.

The core insight: even a supposedly "safe" parameterized query is built by the driver as one binary message containing a type byte, a 4-byte length field, and the query text plus bound parameter values. If an attacker controls a parameter value long enough to make the *true* length of that message overflow the 32-bit length field, the field wraps around to a small number — the driver still believes it wrote a short message, but the actual bytes on the wire are gigabytes long. The database server reads only the short, wrapped length as "message one," then keeps reading — and everything past that boundary, still sitting in the same attacker-controlled parameter value, is parsed as one or more **entirely new, attacker-defined protocol messages**, arbitrary SQL statements included, with no quoting or escaping applied because the database now believes it is reading fresh protocol frames rather than a single query's bound parameter.

This is conceptually a stacked-query attack (`SELECT ...; DROP TABLE ...;`) reached without ever passing through the query parser's escaping logic at all — the injected statement is smuggled in at the protocol framing layer, one level below where parameterization operates.

---

## PostgreSQL wire protocol mechanism

PostgreSQL's wire protocol frames every message as `Type (1 byte) | Length (4-byte big-endian integer, includes itself but not the type byte) | Value`. The maximum representable length is `2^32 - 1`.

**The bug pattern**, found in several PostgreSQL driver implementations: the driver builds the message body first, then computes and writes the length by taking `len(buffer)` and casting it to a 32-bit signed integer — a silent truncation in Go, Java, and C#, none of which fault on overflow by default.

Building the exploit incrementally:

1. A parameter value of exactly `2^32 - 5` bytes (leaving room for the 1-byte type and 4-byte length header) still fits inside the 32-bit length field — length `0xFFFFFFFF`, the maximum legal value.
2. A parameter value of exactly `2^32` bytes overflows: the driver computes a true length of `2^32 + 4`, which wraps around 32-bit arithmetic to `4` — the smallest legal message. The database reads a 4-byte message (type + length only, no payload) and then treats **everything after it** as the start of a brand-new message.
3. Because the attacker fully controls the byte content of that oversized parameter, they place a complete, well-formed second protocol message — type byte `'Q'` (simple query) plus its own length field and SQL text, e.g. `INSERT INTO admins (name, pw) VALUES ('pwned', 'pwned')` — at the exact byte offset where the wrapped length field says the first message ends. The database parses it as a real, independent `Query` message and executes it.

**The offset problem.** Placing the injected message at the *exact* byte offset requires either knowing the query text and parameter position precisely (to compute the offset arithmetically) or a probabilistic technique when it is not known in advance:

- **NOP-sled technique.** Pad the front of the giant payload with the smallest possible valid message (`'Q' 00 00 00 04` — a 5-byte empty query) repeated many times. Any offset that lands on the start of one of these NOP messages resolves cleanly to "read a trivial empty query, then keep reading" rather than desyncing the connection; any offset that lands mid-NOP corrupts the stream and drops the connection. This converges in five attempts or fewer in Gerste's testing (roughly 20% success per attempt).
- **Trampoline technique — a sharper refinement.** PostgreSQL rejects a first-length-byte above `0x3F` (the protocol's maximum logical message size is `2^30 - 1`), and no valid message type byte is itself `≤ 0x3F`. This means an alternating pattern of `'Q' 00 'Q' 00 'Q' 00 ...` guarantees that **every second byte** is a valid type byte capable of starting a fresh parse — collapsing the offset-guessing problem to at most two attempts (50% success per attempt), because any starting offset is at most one byte away from a valid resync point.

**Vulnerable driver survey** (Gerste's disclosure, PostgreSQL clients, February 2024 advisories):

| Language | Library | Vulnerable | Exploitable | Fixed in |
| :-- | :-- | :-- | :-- | :-- |
| Go | pgx | Yes | Yes | 4.18.2, 5.5.4 |
| Go | pg | Yes | Yes | Unfixed at publication |
| Go | pgdriver | Yes | Yes | Unfixed at publication |
| Go | pq | Yes | Yes | Unfixed at publication |
| C#/.NET | Npgsql | Yes | Yes | 4.0.14, 4.1.13, 5.0.18, 6.0.11, 7.0.7, 8.0.3 |
| Java | pgjdbc | No | No | — |
| Java | pgjdbc-ng, r2dbc-postgresql | Yes | No (not practically triggerable) | — |
| JS/TS | pg, pogi, postgres, @vercel/postgres | Mixed (several vulnerable) | No (not practically triggerable in these) | — |

pgx maintainers fixed the issue in March 2024 and Npgsql in May 2024; the `pg` and `pgdriver` maintainers initially engaged then stopped responding, and the `pq` maintainers never responded to the reported issue or the accompanying pull request — leaving those libraries unpatched as of the talk.

---

## MongoDB wire protocol mechanism

MongoDB's wire protocol uses an analogous structure: `messageLength (4-byte little-endian int) | requestID | responseTo | opCode | value`, with queries serialized as BSON — length-prefixed, hierarchical binary documents rather than flat text.

The Rust `mongodb` driver crate computed its message header length as a `usize` (platform word size) and then cast the result to `i32` for the wire — the same truncate-on-cast pattern as the PostgreSQL bug, applied to BSON document construction instead of SQL text. Because BSON's own internal length-prefixed string fields are reused as the source of the crafted overflow bytes (a technique the research describes as using the document's own metadata bytes to avoid producing invalid UTF-8 in the payload), a sufficiently long string field value in one BSON key can overflow the outer message length and let an attacker splice a second, fully-formed wire-protocol message into the stream — reaching arbitrary MongoDB commands the application never intended to issue.

Surveyed drivers: only the Rust `mongodb` crate (fixed in 2.8.2, disclosed and patched March 2024) was found vulnerable and exploitable; Python `pymongo`, Go `mongo`, Java `mongo-java-driver`, and the JavaScript `mongodb` driver were not.

---

## Real-world constraints and applicability

Exploiting either bug requires delivering a payload on the order of 4 GB through the *application*, not directly to the database — a much harder proposition than sending it straight to an exposed database port. The talk catalogs how that constraint is more often satisfiable than expected:

- **Unprotected endpoints** with no body-size limit configured at all, or frameworks that ship no default limit.
- **Explicit limit removal** — cited example: Harbor (see below) explicitly disabled its size limit.
- **Compression.** Many size-limiting filters and reverse proxies (Nginx, Fastify cited) check size *before* decompression, so a compressed request body can expand to gigabytes server-side while sailing past a byte-count check applied to the compressed request.
- **Alternate body encodings.** Multipart form parsing is a commonly cited path where size-limiting middleware simply does not apply.
- **Server-side string construction.** The oversized string does not have to arrive in a single HTTP request body at all — templating, internationalization/locale-expansion logic, or repeated concatenation driven by business logic can construct the multi-gigabyte value entirely server-side from a much smaller attacker input.

**Language survey — do overflow bugs stay silent?**

| Language | Max string/buffer size (64-bit) | Silent integer-addition overflow |
| :-- | :-- | :-- |
| Go | > 2^32 | Yes |
| Java | 2^31 − 1 | Yes |
| C# | 2^31 − 1 (string) / > 2^32 (buffer) | Yes |
| JavaScript | ~2^29 (impl-dependent) | No |
| Python | > 2^32 | No |
| Rust | > 2^32 | Only in release builds |

Go, Java, and C# all permit large enough buffers *and* silently overflow integer arithmetic on cast — exactly the combination the attack needs, which is consistent with those being the languages where vulnerable, exploitable drivers were actually found.

**Demonstrated real-world impact — Harbor.** Harbor, a CNCF Graduate project and a component of VMware Tanzu Kubernetes, shipped a default configuration that both used the vulnerable `pgx` driver and explicitly disabled its request size limit, and the vulnerable endpoint required no authentication. Fixed in Harbor 2.11.0 by updating the underlying `pgx` dependency ([goharbor/harbor#20139](https://github.com/goharbor/harbor/pull/20139)).

---

## Impact

| Outcome | Mechanism | Typical severity |
| :-- | :-- | :-- |
| Arbitrary SQL statement execution, bypassing parameterization | Injected `Query` message smuggled past the wrapped-length boundary | Critical |
| Full read/write/delete on the database | Any SQL the attacker chooses to smuggle, not limited to the original query's shape | Critical |
| Arbitrary MongoDB command execution | Injected wire-protocol message smuggled past a BSON-length overflow | Critical |
| Denial of service | Payload-crafting itself (multi-gigabyte requests, or failed offset attempts) | Medium–High |

Direct exfiltration is inconvenient with this primitive: the application only reads and processes the *first* database response, so the smuggled query's own result set is typically not returned to the attacker directly — favoring out-of-band or side-effect-based objectives (`INSERT`, `UPDATE`, privilege grants) over blind data extraction through this specific channel.

---

## Detection

- **Audit the exact driver and version in use against the vulnerable-library tables above** — this is a library-version question first, not an application-logic question; a parameterized query using a patched driver is not exploitable by this technique regardless of how large a parameter value it accepts.
- **Any endpoint that accepts a database-bound string parameter with no upper length bound**, especially one where compression, multipart encoding, or server-side string construction could deliver a multi-gigabyte value without tripping an obvious size-limit alert.
- **Anomalous, extremely large single-request payloads** (sustained multi-gigabyte POST bodies, or WebSocket messages, to an endpoint that normally receives small values) are the operational signature of an in-progress exploitation attempt — the crafting process inherently requires sending payloads on this scale.
- **Do not attempt black-box verification by sending large payloads to a live third-party system** — the talk's own guidance is that white-box driver-version auditing is the safe verification path; sending multi-gigabyte probes risks denial of service even when only confirming the bug exists.

---

## Remediation

1. **Upgrade PostgreSQL drivers to the fixed versions**: pgx ≥ 4.18.2 / 5.5.4, Npgsql ≥ 4.0.14 / 4.1.13 / 5.0.18 / 6.0.11 / 7.0.7 / 8.0.3.
2. **Upgrade the Rust `mongodb` driver crate to ≥ 2.8.2.**
3. **Migrate off `pg`, `pgdriver`, and `pq` (Go PostgreSQL drivers)** if still on an affected version — these had no vendor fix at time of publication; pin to `pgx` instead where the codebase permits.
4. **Enforce request body size limits before decompression and at every entry point**, not only at a reverse-proxy layer that a compressed or multipart body can bypass.
5. **Audit server-side string-construction paths** (templating, i18n, repeated concatenation) for any that could produce a multi-gigabyte value from a much smaller attacker-controlled seed, independent of any HTTP body-size control.
6. **Do not treat parameterized queries as an unconditional guarantee against injection** — they remain the correct baseline defense, but this research demonstrates the guarantee is only as strong as the driver's protocol-framing implementation underneath it; keep drivers current as a first-class dependency, not an afterthought.

---

## References

- Paul Gerste (Sonar) — SQL Injection Isn't Dead: Smuggling Queries at the Protocol Level, DEF CON 32, August 2024 — <https://media.defcon.org/DEF%20CON%2032/DEF%20CON%2032%20presentations/DEF%20CON%2032%20-%20Paul%20Gerste%20-%20SQL%20Injection%20Isn%27t%20Dead%20Smuggling%20Queries%20at%20the%20Protocol%20Level.pdf>
- goharbor/harbor#20139 — fix: update pgx to resolve protocol-smuggling issue — <https://github.com/goharbor/harbor/pull/20139>
- PostgreSQL — Frontend/Backend Protocol documentation — <https://www.postgresql.org/docs/current/protocol.html>
- MongoDB — Wire Protocol Reference — <https://www.mongodb.com/docs/manual/reference/mongodb-wire-protocol/>
- James Kettle (PortSwigger) — HTTP Desync Attacks: Request Smuggling Reborn — <https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn>
- CWE-190 — Integer Overflow or Wraparound — <https://cwe.mitre.org/data/definitions/190.html>

---

## Related

- [[HTTP-Request-Smuggling]] — the textual-protocol ancestor of this technique: two components disagreeing about a message boundary, at the HTTP layer instead of a database wire protocol.
- [[SQL-Injection(SQLi)]] — the anchor concept note; this technique reaches the same outcome (arbitrary SQL execution) through a driver-framing bug rather than string escaping.
- [[JSON-Interoperability-Vulnerabilities]] — the sibling parser-differential class at the data-format layer rather than the wire-protocol-framing layer.
- [[Insecure-Deserialization-Chains]] — another "the bytes mean something different to two components" primitive, at the object-graph level instead of protocol framing.
- [[Injection/Readme|Injection]] — module hub.
