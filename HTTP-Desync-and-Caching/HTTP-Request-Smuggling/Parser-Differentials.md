# Parser Differentials

Every technique in this module — CL.TE, TE.CL, H2.CL, header-name mutation, cache-key confusion — is a special case of one general idea: two pieces of software that are supposed to agree on the meaning of the same bytes do not, and the gap between their interpretations is exploitable. This note names that idea explicitly and gives it a home independent of HTTP, so the pattern is recognisable the next time it shows up in a format this module does not cover.

> [!info] Conceptual note, not a standalone technique
> This note deliberately does **not** correspond to a single reproducible payload against a live target the way the rest of this section does. It exists to make the shared root cause explicit and to point at where the class shows up outside HTTP. Read [[HTTP-Request-Smuggling]] first for the concrete, testable instance of this idea.

---

## Overview

"Parser differential" is the general name for a class of vulnerability where a document or message is handed to two (or more) parsers in sequence — typically a security control and the thing it is protecting — and an attacker crafts input that both parsers accept, but interpret differently. The security control approves the input based on *its* reading; the protected system acts on a different reading of the *same bytes*. Every finding in this module is one instantiation of that pattern applied to HTTP request framing specifically. The pattern itself is older and broader than HTTP, and researcher @joernchen's *Fun with YAML Confusion* body of work (talks including "The Y in YAML stands for YOLO", presented at conferences including OffensiveCon) applies the identical idea to YAML deserialisation: a YAML value that one parser resolves as a string and another resolves as a different type — or that a security-relevant filter reads one way while the actual consuming parser reads another — produces the same category of bypass as CL.TE smuggling, just in a config file instead of a TCP stream.

> [!warning] Sourcing note for this row
> The talk video for @joernchen's most recent HTTP-adjacent-titled presentation was not text-extractable at the time of writing, and the official conference abstract confirms the content is YAML-parser-confusion research, not an HTTP-specific technique. This note is therefore scoped to the *general concept* the research demonstrates, and the corresponding [[Methodology/Web-Attack-Research-Index|index row]] for this researcher is left at 🟡 rather than flipped to ✅ — nothing here teaches a specific, reproducible HTTP payload attributable to that talk. If you can access the full talk recording or slides directly, treat this note as a stub to be replaced with the specific technique, not as coverage of it.

---

## Why HTTP is such fertile ground for this class

RFC 9112 §6.3 itself acknowledges the framing ambiguity this module exploits and mandates that a recipient encountering both `Content-Length` and `Transfer-Encoding` **must** reject the message — a rule that exists precisely because implementations disagree when both headers are present, and rejecting is the only interpretation every party can agree on. Every real front-end/back-end pair that is vulnerable to smuggling is, definitionally, a pair where at least one side does not follow that MUST. The lesson generalises: **a parser differential is closed by mandating exactly one interpretation and having every implementation reject anything else** — not by trying to make every implementation agree on how to interpret an ambiguous case, which is what decades of independently-written HTTP servers have failed to do.

## Where else the pattern appears

| Domain | The differential | Consequence |
| --- | --- | --- |
| HTTP framing (this module) | `Content-Length` vs `Transfer-Encoding`, obfuscated `Transfer-Encoding` | Request smuggling, cache poisoning |
| HTTP/2 downgrade (this module) | Pseudo-header vs re-serialised HTTP/1.1 request line | H2.CL, H2.TE, request splitting |
| Header-name parsing ([[HTTP-Parser-Inconsistencies]], this module) | Which bytes count as part of a header *name* | WAF bypass, S3 cache-key confusion |
| YAML deserialisation (@joernchen) | Which YAML tag/type a scalar resolves to between a filtering layer and the consuming application | Deserialisation and filter-bypass attacks |
| URL parsing ([[SSRF-Filter-Bypass]]) | Which component of a URL is the host, between a validating library and the fetching library | SSRF, open redirect |
| Path normalisation ([[Web-Cache-Deception]]) | Whether a delimiter or extension changes what resource a path maps to | Cache deception, path traversal |
| JSON/XML | Duplicate keys, differing whitespace/encoding handling between a validator and a parser | Signature bypass, injection |

The shape is identical every time: **find the input two implementations must agree on to be safe, then find the one input where they don't.**

---

## Applying this lens to the rest of the module

When you finish [[HTTP-Request-Smuggling]] and its per-variant notes, revisit them with this framing:

- CL.TE/TE.CL/TE.TE are all "which framing header wins" differentials.
- H2.CL/H2.TE are "does the downgrade proxy trust the reconstructed `Content-Length` or the original stream framing" differentials.
- [[HTTP-Parser-Inconsistencies]]'s pathname-trim and header-folding findings are "what counts as whitespace, and where does a header value end" differentials.
- [[Web-Cache-Poisoning]] and [[Web-Cache-Deception]] are differentials in what a *cache* considers part of the key versus what the *origin* considers part of the request.

Recognising the shared shape is what lets you generate new hypotheses against a target that has already been hardened against the specific published payloads — ask "what else might these two components disagree about" rather than replaying known CL.TE strings.

---

## References

- [RFC 9112 — HTTP/1.1 message syntax and framing, §6.3 Message Body Length](https://www.rfc-editor.org/rfc/rfc9112#section-6.3)
- [OffensiveCon — joernchen speaker page](https://www.offensivecon.org/speakers/2025/joernchen.html)
- [PortSwigger — Top 10 web hacking techniques (annual roundups)](https://portswigger.net/research)
- [CWE-444 — Inconsistent Interpretation of HTTP Requests](https://cwe.mitre.org/data/definitions/444.html)
- [CWE-436 — Interpretation Conflict](https://cwe.mitre.org/data/definitions/436.html)

## Related

- [[HTTP-Request-Smuggling]] — the concrete, testable HTTP-framing instance of this pattern; section hub.
- [[HTTP-Parser-Inconsistencies]] — path/header-name parsing differentials within this same module.
- [[HTTP-2-Desync-Attacks]] — the h2-to-h1 downgrade as a parser differential.
- [[Web-Cache-Deception]] — the path-normalisation differential applied to cache keys.
- [[SSRF-Filter-Bypass]] — the URL-parsing differential applied to outbound fetch validation.
- [[Methodology/Web-Attack-Research-Index|Web Attack Research Index]] — coverage tracker; this row stays 🟡.
- [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/Readme|HTTP Request Smuggling]] — section hub.
- [[HTTP-2-Protocol-Fundamentals]] — the structural framing HTTP/2 uses to close the HTTP/1.1 CL/TE differential, and why the downgrade point reopens it.
