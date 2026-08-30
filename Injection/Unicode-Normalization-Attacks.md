# Unicode Normalization Attacks

A WAF, a CDN, an application framework, and a database can each transform the same request body differently on its way through — decoding, case-folding, or canonicalizing Unicode text — and Ryan Barnett (Akamai) and Isabella Barnett showed at Black Hat USA 2025 that the gap between what the *first* component inspected and what the *last* component actually acts on is, itself, the vulnerability class (CWE-180: Incorrect Behavior Order — Validate Before Canonicalize).

> [!warning] Authorized use only
> These techniques bypass WAF and input-filter blocklists by construction, reaching XSS, SSTI, open redirect, HTTP response/header splitting, and RCE in vulnerable configurations. Test only systems you own or have explicit written authorization to test.

---

## Overview

Barnett describes the shape of the bug with a "telephone game" analogy: a request body passes through a CDN, then possibly a reverse proxy or WAF, then the application, and each hop may perform its own Unicode decoding, normalization, or case transformation before handing the (now-different) bytes to the next hop. A security control inspecting the request at any one hop is validating a string that may not be the string a later hop actually acts on — the same "parser differential" root cause behind [[HTTP-Request-Smuggling]] and [[JSON-Interoperability-Vulnerabilities]], applied to Unicode text transformation instead of protocol framing or document parsing.

Unicode's scale is what makes this durable as an attack surface rather than a one-off bug: ASCII is 128 fixed 7-bit characters, Unicode covers a vastly larger range of codepoints stored as UTF-8, UTF-16, or UTF-32 with variable byte width, and it defines multiple **normalization forms** — NFC (canonical decomposition then canonical composition), NFD (canonical decomposition), NFKC and NFKD (the same, but using *compatibility* decomposition, which additionally collapses characters that are visually or semantically similar but not canonically identical, e.g. ligatures, fullwidth forms, and some accented letters). A WAF normalizing with one form while the backend normalizes with another — or one of the two not normalizing at all — reopens exactly the disagreement HTTP request smuggling exploits, one layer up the stack.

The talk organizes the technique family into five categories.

---

## Decoding errors (mojibake) — CWE-172

Multi-byte UTF-8 characters encode their byte length in the leading bits of the first byte. A component that is not fully multi-byte-aware — decoding byte-by-byte, or truncating mid-character — produces **mojibake**: garbled output where a multi-byte sequence is split and each remaining byte is reinterpreted independently. This is not merely a cosmetic bug: a filter checking for a blocklisted ASCII sequence inside what it treats as a single-byte string can miss a match entirely when that sequence only comes into existence after a downstream component finishes (or fails to finish) multi-byte decoding, and CAPEC-80 (Reflection Injection via UTF-8 Encoding) catalogs this as its own established attack pattern. The talk's practical guidance: many common tooling chains, including default text editors and some Burp components, are not fully multibyte-aware, and a UTF-8-correct tool (the talk recommends Burp's "Decoder Improved" extension, and CyberChef for interactive byte-level analysis) is required to reliably construct and verify payloads in this category.

---

## Truncation via codepoint/byte overflow

When a component stores a decoded Unicode character into a fixed-width slot — a single byte, or a JavaScript UTF-16 code unit — a codepoint too large for that slot does not fail closed; the high bits are silently discarded, which behaves like a modulo operation on the codepoint value. An attacker can therefore choose a multi-byte codepoint whose *low* byte or low 16 bits happen to equal a specific, blocklisted ASCII character:

- **Single-byte storage overflow.** Codepoints `0x4E41`, `0x4F41`, `0x5041`, `0x5141` all collapse to the ASCII letter `A` once truncated to one byte (`0x..41 % 0x100 = 0x41`), verifiable directly: `String.fromCodePoint(0x4e41 % 256, 0x4f41 % 256, ...) // "AAAA"`. A filter inspecting the pre-truncation, non-ASCII input will not match a blocklisted `A`; the component that later truncates it will.
- **JavaScript `String.fromCharCode()` overflow.** This function accepts values beyond its nominal 0–0xFFFF range and wraps them by overflow, so codepoints offset by exactly `0x10000` from the target character reconstruct it after the wrap: `String.fromCharCode(0x10000 + 0x31, 0x10000 + 0x33, 0x10000 + 0x33, 0x10000 + 0x37) // "1337"`.
- **Documented real-world application.** A published Microsoft bug-bounty writeup used exactly this class of truncation to smuggle CRLF sequences past a filter and turn a header-injection primitive into XSS.

This truncation technique was originally identified by Ryan Barnett and folded directly into PortSwigger tooling: he contributed the pull request adding truncation-attack support to **ActiveScan++**, PortSwigger built a **Hackvertor** tag to reproduce the truncated characters programmatically, and the **Shazzer** Unicode character table was updated to surface candidate truncation characters for a given target byte.

---

## Confusables

Unicode defines many characters from different scripts or blocks that render visually identical, or near-identical, but occupy different codepoints — a Cyrillic or Greek letter that looks like its Latin counterpart, or a fullwidth form of an ASCII punctuation mark. A blocklist filter written against the ASCII form (`<`, `>`, `/`) does not match its visual lookalike (e.g. the fullwidth angle brackets U+FF1C / U+FF1E). If a downstream component normalizes that lookalike back to its ASCII equivalent — under NFKC/NFKD compatibility normalization, or under a locale-specific "best-fit" charset conversion table such as the Windows ANSI best-fit mappings — the blocked character reappears exactly where the filter already decided it was safe. (The Windows ANSI best-fit conversion mechanism referenced here is the same mechanism [[Injection/OS-Command-Injection/OS-Command-Injection|OS Command Injection]]'s WorstFit section documents in depth for command-line escaping; this talk applies the identical confusable-collapse idea to WAF/filter bypass more broadly, not just to shell argument escaping.) The Unicode Consortium's own confusables reference (`util.unicode.org/UnicodeJsps/confusables.jsp`) is the standard tool for finding a visually matching substitute for any blocked character.

---

## Casing and combining diacritics

Case transformation is not always a fixed 1:1 byte-length operation. Some characters expand when case-folded — the Turkish dotted capital İ (U+0130) lowercases to a two-character sequence (`i` plus a combining dot above) under Unicode's default case-folding rules — so a length-based validation check performed *before* case-folding can pass a string that grows past an intended length limit only after the case transformation a downstream component applies. Combining diacritical marks compound the same class of problem: a base character followed by one or more combining-mark codepoints can visually alter or obscure the base character while a naive string-equality or blocklist check inspects only the base codepoint, and NFD decomposition (which separates a precomposed accented character into base + combining marks) versus NFC (which recomposes them) gives an attacker a further lever over which representation a given filter sees.

**Real-world account-takeover case cited in the talk**: a documented zero-click account-takeover chain built on Punycode/IDN homograph confusion in combination with normalization-order mishandling — the mechanism by which internationalized domain names collapse visually similar characters into a different underlying ASCII domain — demonstrating that this class extends past web input filtering into identity and domain-trust decisions.

---

## Server-Side Template Injection angle

The talk connects Unicode normalization bypass directly to template-engine filtering (FreeMarker is named specifically): an SSTI blocklist written against the literal ASCII syntax of a template directive can be defeated the same way any other blocklist in this note is defeated — a confusable, truncated, or differently-normalized representation of the blocked syntax that the filter does not recognize, but that the template engine's own internal normalization step resolves back to the dangerous directive before evaluating it. See [[Serialization-and-Templating/Server-Side-Template-Injection(SSTI)/Server-Side-Template-Injection(SSTI)|Server-Side Template Injection (SSTI)]] for the base technique this normalization angle extends.

---

## Tooling

| Tool | Use |
| :-- | :-- |
| Sonar UTF-8 Visualizer (`sonarsource.github.io/utf8-visualizer`) | Inspect a string's codepoints, raw bytes, and UTF-8 encoding side by side. |
| CyberChef (`gchq.github.io/CyberChef`) | Interactive byte-level decode/encode chains for constructing truncation and mojibake payloads. |
| Unicode Consortium IDNA tool (`util.unicode.org/UnicodeJsps/idna.jsp`) | Test how a string resolves under IDN normalization rules. |
| Unicode Consortium Confusables tool (`util.unicode.org/UnicodeJsps/confusables.jsp`) | Find visually similar codepoints for a target blocked character. |
| Windows Best-Fit mapping tables (`unicode.org/Public/MAPPINGS/VENDORS/MICSFT/WindowsBestFit/`) | Reference tables for the ANSI best-fit conversions relevant to confusable collapse on Windows. |
| Burp Suite — ActiveScan++ (truncation-aware) and the "Decoder Improved" extension | Automated truncation-technique detection, and multibyte-aware manual decoding respectively. |
| Hackvertor | Programmatically reproduces truncated/confusable Unicode payloads for repeat testing. |
| Shazzer Unicode table (`shazzer.co.uk/unicode-table`) | Reference table surfacing candidate truncation source characters for a chosen target byte. |
| worts.fit | Community reference tool for exploring WorstFit-style best-fit collapse candidates. |

---

## Impact

| Outcome | Mechanism | Typical severity |
| :-- | :-- | :-- |
| Cross-site scripting (XSS) | Confusable or truncated payload bypasses a WAF/filter, resolves to the blocked markup downstream | High |
| Server-Side Template Injection | Normalization-differential bypass of a template-directive blocklist | Critical |
| HTTP response/header splitting, CRLF-derived attacks | Truncation-overflow reconstruction of CR/LF bytes past a filter | High |
| Open redirect | Confusable or normalization-differential bypass of a host/URL allowlist check | Medium |
| Account takeover / identity confusion | IDN homograph and normalization-order mishandling in domain or identity comparison logic | Critical |
| General input-validation/WAF bypass | Any of the above categories defeating a blocklist that inspects pre-normalization input | Medium–High |

---

## Detection

- **Confirm which Unicode normalization form (if any) every component in the request path applies, and in what order relative to validation** — CWE-180 is exactly "validate before canonicalize"; a control that normalizes *after* it decides whether to block is the root-cause pattern for the entire category.
- **Fuzz filters with the confusables, truncation, and NFC/NFD/NFKC/NFKD variants of every blocklisted character**, not just the ASCII form — Shazzer and the Unicode Consortium confusables tool both enumerate candidates systematically rather than requiring manual guessing.
- **Treat any WAF or filter that operates on raw request bytes without documented, explicit normalization as unverified** until tested against this category — silence on normalization order is not the same as safety.
- **Watch for mojibake in logs or stored data** as a retrospective signal that a multi-byte-unaware component processed attacker-controlled input somewhere in the pipeline.

---

## Remediation

1. **Validate after normalization, never before** — canonicalize (decide on and apply one normalization form, consistently, at the earliest trust boundary) and only then run blocklist or allowlist checks, closing the CWE-180 ordering bug directly.
2. **Use the same normalization form everywhere in the request path.** A WAF normalizing to NFC while the backend normalizes to NFKC (or not normalizing at all) reopens the gap regardless of how careful either individual component's own logic is.
3. **Prefer allowlists of permitted characters/codepoints over blocklists of forbidden ones**, especially for identity-relevant fields (usernames, domains, filenames) where confusable and homograph attacks are highest-impact.
4. **Ensure every component in the pipeline is genuinely multi-byte-aware**, including logging, editors, and internal tooling, not only the primary request parser — mojibake anywhere in the chain indicates a byte-level rather than character-level implementation.
5. **Re-validate length constraints after case-folding or other length-changing transformations**, not only on the pre-transformation input, to close the casing-expansion truncation gap.
6. **For domain/identity comparisons, apply IDNA/Unicode Consortium-recommended normalization and confusable-detection logic rather than a custom or partial implementation** — homograph and normalization-order bugs in identity checks carry account-takeover-level impact.

---

## References

- Ryan Barnett and Isabella Barnett — Lost in Translation: Exploiting Unicode Normalization, Black Hat USA 2025 — <https://i.blackhat.com/BH-USA-25/Presentations/USA-25-Barnett-Lost-In-Translation-Exploiting-Unicode-compressed.pdf>
- PortSwigger Research — Bypassing character blocklists with Unicode overflows — <https://portswigger.net/research/bypassing-character-blocklists-with-unicode-overflows>
- PortSwigger Research — Top 10 web hacking techniques of 2025 — <https://portswigger.net/research/top-10-web-hacking-techniques-of-2025>
- CWE-180 — Incorrect Behavior Order: Validate Before Canonicalize — <https://cwe.mitre.org/data/definitions/180.html>
- CWE-172 — Encoding Error — <https://cwe.mitre.org/data/definitions/172.html>
- CAPEC-80 — Reflection Injection via UTF-8 Encoding — <https://capec.mitre.org/data/definitions/80.html>
- Unicode Consortium — Unicode Normalization Forms (UAX #15) — <https://unicode.org/reports/tr15/>

---

## Related

- [[Practical-Labs/Lab-Unicode-Normalization-Bypass|Lab: Unicode Normalization Bypass]] — hands-on lab exercising this technique end to end.
- [[HTTP-Request-Smuggling]] — the same parser/canonicalization-order disagreement, at HTTP framing instead of Unicode text.
- [[JSON-Interoperability-Vulnerabilities]] — the same multi-component parser-differential root cause applied to JSON documents.
- [[Injection/OS-Command-Injection/OS-Command-Injection|OS Command Injection]] — the WorstFit section documents the Windows ANSI best-fit confusable-collapse mechanism this note's Confusables section references.
- [[Serialization-and-Templating/Server-Side-Template-Injection(SSTI)/Server-Side-Template-Injection(SSTI)|Server-Side Template Injection (SSTI)]] — the sink this note's normalization bypass angle targets for template-directive blocklists.
- [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Readme|Cross-Site Scripting (XSS)]] — the most common outcome of a successful confusable/truncation filter bypass.
- [[Injection/Readme|Injection]] — module hub.
