# Weak Transport Layer Security

TLS is what stops the network between a client and a server from reading or altering an HTTPS conversation, and "deployed with TLS" is not the same claim as "deployed with TLS configured correctly" — the protocol version negotiated, the cipher suite chosen, and the certificate presented can each independently undermine the guarantee the padlock icon implies.

> [!info] WSTG-CRYP-01
> This note covers **WSTG-CRYP-01 — Testing for Weak Transport Layer Security**, from the OWASP WSTG v4.2 Weak Cryptography chapter. [[Misconfiguration-Vulnerabilities]] item 3 covers this in one paragraph as part of a fifteen-item checklist; this note is the dedicated treatment.

---

## Overview

WSTG frames three objectives for this test: check how the TLS service itself is configured, examine the certificate's cryptographic strength and validity, and confirm TLS is applied consistently rather than being optional or bypassable somewhere in the application. A weak finding here is unusual among web vulnerabilities in that most of the named attacks require **an active man-in-the-middle position** — the tester (or attacker) must already sit on the network path, not merely send requests to the server. That precondition matters for grading severity, and it is easy to lose sight of when a scanner prints a red "CRITICAL" line for a cipher suite nobody will ever actually negotiate.

This note is organized around currency, because that is where thin coverage of this case usually goes wrong: presenting a 2012 attack against a protocol no client has shipped in a decade as though it were live risk. Where a finding is real but effectively unexploitable today, this note says so explicitly rather than leaving severity to the reader's assumptions.

---

## Protocol Versions and Their Status

| Version | Status | Deprecating authority | Notable attack |
| --- | --- | --- | --- |
| SSLv2 | Broken; unsupported by any current library | — | DROWN (2016) |
| SSLv3 | Broken; unsupported by any current library | — | POODLE (2014) |
| TLS 1.0 | **MUST NOT be negotiated** | RFC 8996 (2021) | BEAST (2011) |
| TLS 1.1 | **MUST NOT be negotiated** | RFC 8996 (2021) | — (deprecated alongside 1.0, no dedicated named attack) |
| TLS 1.2 | Current; acceptable when configured with modern ciphers | — | none as a protocol; weaknesses live in the cipher/extension choices below |
| TLS 1.3 | Current, preferred | RFC 8446 (2018) | — |

**RFC 8996 is unambiguous, and worth quoting precisely** because "should be avoided" and "must not be used" are different findings: *"TLS 1.0 MUST NOT be used. Negotiation of TLS 1.0 from any version of TLS MUST NOT be permitted."* The same MUST NOT applies to TLS 1.1. This upgrades what BCP 195 (RFC 7525) originally phrased as SHOULD NOT to a hard requirement, on the grounds that both versions depend on SHA-1 for handshake integrity, lack AEAD support, and require support for outdated cipher suites — RFC 8996 puts the resulting downgrade-attack cost at roughly 2^77 operations, "well below the acceptable modern security margin."

Confirmed on this machine (OpenSSL 3.6.3): `openssl s_client` supports `-tls1`, `-tls1_1`, `-tls1_2`, `-tls1_3` as explicit version-forcing flags, but current distribution builds increasingly drop the ability to *negotiate* the older ones at all — which is the practical effect of RFC 8996 propagating into library defaults. WSTG makes the identical point: "OpenSSL/GnuTLS builds bundled with current operating systems frequently drop support for obsolete things like SSLv2 and EXPORT ciphers, so confirm your binary handles them or you risk a false negative" (i.e., your scanner may report a protocol as unsupported by the server when it is actually unsupported by your own client).

TLS 1.3 (RFC 8446) removes the specific weaknesses several of the named attacks below depend on: it drops static RSA/DH key exchange (every 1.3 handshake gets forward secrecy), drops compression, drops CBC-mode and RC4 from the cipher list (AEAD-only), and forbids in-protocol renegotiation. A server offering **only** TLS 1.2+ with modern AEAD suites, or TLS 1.3, has already closed off DROWN, POODLE, BEAST, FREAK, NOMORE, Lucky 13, CRIME, and LOGJAM as live options — those attacks all depend on a legacy protocol or cipher class TLS 1.3 does not have.

---

## Cipher-Suite and Extension Weaknesses

| Weakness | What it is | Attack |
| --- | --- | --- |
| EXPORT-grade cipher suites | 1990s US export-control-crippled ciphers (40/56-bit) | FREAK (2015) |
| NULL ciphers | Authentication with **no encryption at all** — RFC 4785 defines them, and their use over most transports is inappropriate by design (RFC 7672 covers the SMTP-specific case) | trivial passive read; not a named "attack" because there is nothing to break |
| RC4 | Stream cipher with statistical keystream biases; RFC 7465 prohibits its use in TLS entirely | NOMORE (2013) |
| CBC-mode ciphers (TLS 1.0/1.1 specifically) | Predictable IV chaining exploited via timing/padding side channels | BEAST (2011), Lucky 13 (2013) |
| TLS compression | Compression ratio leaks plaintext length/content — the same class of side channel as BREACH at the HTTP layer | CRIME (2012) |
| Weak/short DHE parameters | Server offers a small (≤512–1024-bit) finite-field DH group, brute-forceable with precomputation | LOGJAM (2015) |

Every one of these except NULL ciphers is a genuine finding **only if the server will actually negotiate it** — see Grading below. A weak suite that appears in a scan's advertised list but is never selected in a real handshake is not the same finding as one your scanner successfully negotiated.

---

## Named-Attack Currency

Every attack above is real, was real when disclosed, and none of them are current news. State this plainly in a report rather than letting a scanner's alert-red formatting imply otherwise:

- **All require an active network position** (on-path MitM, or in DROWN's case, a separate vulnerable server sharing the same key) — none are exploitable by a remote attacker who can merely reach the HTTPS port. WSTG says this outright: most "demand an active MitM position plus heavy resources, making real-world exploitation impractical for most adversaries," realistically "unlikely to be exploited by anyone other than nation states."
- **All are 9 to 15 years old** (2011–2016) and were mitigated by protocol/library changes that current browsers and current server software apply by default. A modern browser will not negotiate SSLv2/v3, TLS 1.0/1.1, RC4, or EXPORT ciphers regardless of what the server offers — client-side defaults now do as much protective work as the server configuration.
- **The realistic residual population is legacy servers, appliances, and internal services** that were configured years ago and never re-touched — embedded device management interfaces, old load balancers, internal API gateways — not modern greenfield deployments.

This is the load-bearing distinction for grading: **a negotiable weak suite is a genuine finding** — you completed a real handshake using it, so it is reachable by anyone who can reach the port, including a downgrade-capable client an attacker controls. **A weak suite kept specifically and deliberately for legacy-client compatibility** (a documented business reason — old point-of-sale terminals, an unavoidable legacy integration) is not a false positive; it is real and negotiable, but it is a **risk-accepted finding**, not a defect nobody noticed. Distinguish that from the actual false positive WSTG scanning produces constantly: a suite listed in the server's advertised configuration that the server in fact refuses to complete a handshake with — offered but never negotiable. Confirm with a real handshake, never with an advertised-list read alone.

---

## Certificate Validation Problems

- **Key length.** Minimum 2048 bits for RSA. Shorter is a finding regardless of anything else being correct.
- **Signature algorithm.** SHA-256 or stronger. MD5 and SHA-1 signatures are both out.
- **Validity window.** Must fall inside the certificate's stated dates. Public CAs have capped certificate lifetime at **398 days** for certificates issued from 1 September 2020 onward (CA/Browser Forum Baseline Requirements, as cited by WSTG) — a certificate exceeding that lifetime on a public CA chain is itself a red flag for how it was issued.
- **Trust chain.** Signed by a publicly trusted CA for internet-facing systems, an internal CA for internal-only systems. Don't write up an internal application's internally-issued certificate as "untrusted" purely because your own testing machine doesn't carry that internal CA in its trust store.
- **Name matching.** Current browsers check the certificate's **SAN** (Subject Alternative Name) field exclusively and ignore the legacy CN field entirely for hostname validation. A cert whose SAN doesn't cover the hostname is a mismatch even if an old CN field happens to match.
- **How you connect matters.** Connecting by bare IP address instead of hostname makes any certificate appear untrusted (there is no name to validate against) — confirm you're testing the intended hostname via SNI, not an IP.
- **Wildcards** (`*.example.org`) are a convenience/security tradeoff — one compromised wildcard key affects every covered subdomain. Certificates and their SANs can also leak internal hostnames that were never meant to be public.
- **Known implementation bugs**, worth a version/config check even on a currently-valid cert chain: the Debian OpenSSL predictable-RNG flaw (CVE-2008-0166), OpenSSL insecure renegotiation (CVE-2009-3555), Heartbleed (CVE-2014-0160), and the F5-specific TLS POODLE variant (CVE-2014-8730).

---

## How to Test

### Automated scanning

Three tools, verified against their own documentation rather than remembered flags:

```bash
# nmap NSE — full cipher/protocol inventory with a letter grade per suite
nmap -sV --script ssl-enum-ciphers -p 443 target.example
```

`ssl-enum-ciphers` opens a separate connection per cipher/compressor combination and reports acceptance or rejection, grouped by protocol version, each cipher graded A–F by key-exchange and stream-cipher strength (the Qualys SSL Labs methodology, minus the protocol-version weighting that makes up 30% of an actual SSL Labs score). It also flags known issues directly — its documented warning text includes `64-bit block cipher 3DES vulnerable to SWEET32 attack` and `Broken cipher RC4 is deprecated by RFC 7465`.

```bash
# sslscan — verified flags per its current man page
sslscan --show-certificate target.example:443
sslscan --tls10 --tls11 target.example:443   # force-test the deprecated versions specifically
sslscan --no-colour target.example:443       # plain output for report artefacts
```

`sslscan`'s man page documents the target as `host:port | host`, and colour-codes results in its own terminal output: red background for NULL/anonymous ciphers, red for demonstrated vulnerabilities, yellow for weak-or-too-new algorithms, green for current best practice.

```bash
# testssl.sh — not installed on this machine; verify current flags with testssl.sh -h before relying on them
testssl.sh target.example                # full default run: protocols, cipher categories, FS, certs, headers, vulnerabilities
testssl.sh -p target.example:443         # -p / --protocols: SSLv2–TLS1.3 plus QUIC/SPDY/ALPN where applicable
testssl.sh -S target.example:443         # -S / --server_defaults (documented with an underscore, not a hyphen)
testssl.sh -U target.example:443         # -U / --vulnerable: the complete named-vulnerability battery
testssl.sh -E target.example:443         # -E / --cipher-per-proto: every cipher, sorted by strength, per protocol
```

A single-check flag (`-p`, `-S`, `-U`, `-E`, …) suppresses the default full run and performs only what you asked for. `-H`/`--heartbleed` is the Heartbleed-specific check — not `-h`, which is the HTTP-header check.

### Manual verification

Confirm any automated finding by completing a real handshake yourself. This machine's OpenSSL (3.6.3) supports forcing a specific version:

```bash
openssl s_client -connect target.example:443 -servername target.example -tls1_2 </dev/null
openssl s_client -connect target.example:443 -servername target.example -tls1_1 </dev/null   # expect a connection failure on a compliant server
```

A successful `-tls1` or `-tls1_1` handshake against a production host is a direct RFC 8996 violation — report it as such, not as a scanner line. Where this build's OpenSSL genuinely cannot negotiate an obsolete version (no `-ssl2`/`-ssl3` flag is exposed by this build's `s_client -help`, and running `openssl ciphers -v 'EXPORT'` on this machine returns `no cipher match` — export ciphers are compiled out entirely), that is the client dropping support, not evidence the server doesn't offer it; fall back to `nmap`/`sslscan`/`testssl.sh`, which implement their own protocol handshakes independent of the local OpenSSL build for exactly this reason.

### Grading a result

Before writing severity, ask three questions in order: (1) Did I complete a real handshake with the weak protocol/cipher, or only see it in an advertised list? (2) Is there a documented, deliberate reason (legacy client support) for keeping it? (3) Does the application depend on any TLS-adjacent control elsewhere that this weakness would defeat — see [[HSTS]] and [[Authentication-Testing/Testing-for-Credentials-Transported-over-an-Encrypted-Channel|Testing for Credentials Transported over an Encrypted Channel]] (WSTG-CRYP-03), the check WSTG runs immediately after this one, reusing the same traffic capture. A negotiable weakness with no documented reason is a straightforward finding; a negotiable weakness kept for a named legacy client is real and reportable but risk-accepted, not a false positive; an advertised-but-unnegotiable weakness is the false positive to filter out before it reaches a report.

---

## Evidence to Capture

- The exact tool output showing a **completed handshake** (not just an advertised cipher list) using the weak protocol/cipher, per host and port.
- Certificate chain detail: issuer, validity window, key length, signature algorithm, SAN list.
- For any named attack you assert is exploitable, the specific precondition met (e.g., "on-path position available via the shared test network" for a lab demonstration) — never assert exploitability of a MitM-dependent attack you have not actually demonstrated from an on-path position.

---

## Impact

| Finding | Typical severity | Reasoning |
| --- | --- | --- |
| TLS 1.0/1.1 negotiable on a production host | Medium to high | Direct RFC 8996 violation; downgrade attacks require MitM but the noncompliance itself is unambiguous. |
| RC4, NULL, or EXPORT cipher negotiable | High | RFC-prohibited, actively weak, negotiable by a downgrade-capable client an attacker controls. |
| Weak/short DHE parameters (LOGJAM-class) | Medium | Requires precomputation investment; real but resource-gated. |
| Expired, self-signed (on a public host), or hostname-mismatched certificate | High | Directly defeats the identity guarantee TLS exists to provide. |
| Weak suite offered but never negotiable in practice | Informational | The false positive to filter — see Grading above. |
| Weak suite negotiable, retained for a documented legacy client | Medium, marked risk-accepted | Real and reportable, but a business decision rather than an oversight — see [[Informational-Only-Issues]]. |
| SHA-1/MD5-signed certificate, otherwise valid | Medium | No current forgery is public, but browsers already reject SHA-1 chains; finding is largely a hygiene/compliance one now. |

---

## Detection

- **Protocol/cipher downgrade attempts are visible at the load balancer or TLS terminator**, which logs the negotiated protocol and cipher per connection — alert on any connection that negotiates below TLS 1.2, since a compliant fleet should show zero of these in steady state after remediation.
- **Repeated ClientHello messages probing different protocol versions from one source** in a short window is a TLS scanner's signature (nmap, sslscan, and testssl.sh all behave this way), distinguishable from normal client retry behaviour by volume and version-sweep pattern.
- **Certificate monitoring** (Certificate Transparency log watching, internal expiry alerting) catches the validity-window class of finding before a tester or an attacker does.

---

## Remediation

1. **Disable TLS 1.0 and TLS 1.1 outright** — RFC 8996 makes this a MUST, not a recommendation. Configure the server to refuse negotiation of both entirely.
2. **Restrict the cipher suite list to modern AEAD suites** with forward secrecy (ECDHE/DHE key exchange, AES-GCM or ChaCha20-Poly1305). Remove RC4, NULL, EXPORT, and CBC-mode suites where TLS 1.2 support must be retained alongside 1.3.
3. **Prefer TLS 1.3** wherever the stack and any required legacy clients allow it — it removes the vulnerable cipher/extension classes structurally rather than requiring them to be individually disabled.
4. **Use Mozilla's Server Side TLS guide** as a maintained, versioned baseline configuration rather than hand-assembling a cipher string from a checklist that ages.
5. **Renew certificates within the 398-day cap**, use 2048-bit-minimum keys and SHA-256-or-stronger signatures, and verify the SAN (not just CN) covers every hostname the certificate is served for.
6. **Pair the fix with HSTS** so a client cannot be downgraded to plain HTTP in the first place — see [[HSTS]].
7. **If a legacy-client exception is genuinely required**, document it explicitly (which client, why, expiry/review date) so it reads as risk-accepted in the next test rather than as an unexplained regression.

---

## References

- [OWASP Web Security Testing Guide — Testing for Weak Transport Layer Security](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/01-Testing_for_Weak_Transport_Layer_Security) — WSTG-CRYP-01.
- [RFC 8996 — Deprecating TLS 1.0 and TLS 1.1](https://www.rfc-editor.org/rfc/rfc8996.html)
- [RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446.html)
- [RFC 7465 — Prohibiting RC4 Cipher Suites](https://www.rfc-editor.org/rfc/rfc7465.html)
- [RFC 4785 — Pre-Shared Key (PSK) Ciphersuites with NULL Encryption for TLS](https://www.rfc-editor.org/rfc/rfc4785.html)
- [Mozilla — Server Side TLS guide](https://wiki.mozilla.org/Security/Server_Side_TLS)
- [nmap NSE — ssl-enum-ciphers](https://nmap.org/nsedoc/scripts/ssl-enum-ciphers.html)
- [sslscan](https://github.com/rbsec/sslscan)
- [testssl.sh](https://testssl.sh/)
- [OWASP Transport Layer Protection Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html)

---

## Related

- [[Misconfiguration-Vulnerabilities]] — item 3 in the parent checklist; this note is that item in depth.
- [[HSTS]] — the header that prevents downgrade to plain HTTP in the first place.
- [[Authentication-Testing/Testing-for-Credentials-Transported-over-an-Encrypted-Channel|Testing for Credentials Transported over an Encrypted Channel]] — WSTG-CRYP-03, the next check in the same testing pass, reusing the same traffic capture.
- [[Cryptographic-Vulnerabilities]] — application-layer crypto flaws, distinct from transport-layer misconfiguration.
- [[Informational-Only-Issues]] — grading a negotiable-but-risk-accepted finding honestly.
- [[Crypto-and-Configuration/Readme|Cryptography & Configuration]] — parent module hub.
