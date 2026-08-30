# WSTG Weak Cryptography

Weak Cryptography is the WSTG category testing whether an application protects data in transit and at rest with cryptography that actually holds — correctly configured transport encryption, primitives without known breaks, and channels that never carry sensitive data unencrypted. It follows Error Handling because a verbose error page is often how a tester first learns which crypto library or cipher suite is in play, and it precedes Business Logic Testing, where cryptographic weaknesses often resurface as a way to forge or predict application state.

## Scope of this category

CRYP covers four checks: transport-layer configuration (TLS version, cipher suites, certificate validity), a specific structural attack against CBC-mode ciphertext (the padding oracle), any channel that carries credentials or sensitive data without encryption, and weak cryptographic primitives more broadly — short keys, deprecated algorithms, predictable randomness, or crypto wired together incorrectly even when the underlying algorithm is sound. It excludes the application-logic abuse of a token or session identifier once it has already been forged; that belongs to Session Management or Business Logic Testing. The mechanics live in `Crypto-and-Configuration/Cryptographic-Flaws/` (23 notes total in the parent module): the padding oracle has its own dedicated note, while an ECB-mode weakness and hash-length extension are sections (§1, §4) inside the single `Cryptographic-Vulnerabilities.md` note rather than separate pages — this router stays at "is the check performed, and against what."

## Testing order

Test Weak Transport Layer Security first (WSTG-CRYP-01), since it is active but non-intrusive — a TLS scan negotiates connections against every host and port in scope but sends no exploit payload — and its result (an old protocol version still negotiable, a weak cipher suite offered) changes how much confidence to place in every other channel checked afterward. Test Sensitive Information Sent via Unencrypted Channels next (WSTG-CRYP-03), because it reuses the same traffic capture: once TLS posture is known, check whether credentials, tokens, or PII ever traverse a plaintext fallback, an unencrypted internal hop, or a mixed-content resource on an otherwise-HTTPS page. Test Weak Encryption (WSTG-CRYP-04) third, auditing the primitives the application itself chose — token generation, password storage, encrypted cookie or parameter values — since this requires identifying and reverse-engineering an application-specific scheme rather than scanning a protocol. Test the Padding Oracle (WSTG-CRYP-02) last, because it is the most invasive of the four: exploiting one is often thousands of requests against a live encryption/decryption oracle, and it is only worth the request volume once WSTG-CRYP-04 has already confirmed CBC-mode encryption is actually in use somewhere reachable.

## Test cases

| ID | Test | Where it's covered |
|----|------|--------------------|
| WSTG-CRYP-01 | Testing for Weak Transport Layer Security | [[Crypto-and-Configuration/Weak-Transport-Layer-Security\|Weak Transport Layer Security]] |
| WSTG-CRYP-02 | Testing for Padding Oracle | [[Crypto-and-Configuration/Cryptographic-Flaws/Padding-Oracle-Attacks\|Padding Oracle Attacks]] |
| WSTG-CRYP-03 | Testing for Sensitive Information Sent via Unencrypted Channels | [[Authentication-Testing/Testing-for-Credentials-Transported-over-an-Encrypted-Channel\|Testing for Credentials Transported over an Encrypted Channel]] |
| WSTG-CRYP-04 | Testing for Weak Encryption | [[Crypto-and-Configuration/Cryptographic-Flaws/Cryptographic-Vulnerabilities\|Cryptographic Vulnerabilities (Web/App Layer)]] |

WSTG-CRYP-03's target note is filed under `Authentication-Testing/` rather than `Crypto-and-Configuration/` because its focus is specifically credential transport during login and session establishment; the check itself — is anything sensitive ever sent in the clear — is identical in spirit to what this category asks.

## What "done" looks like

A TLS scan result recorded for every distinct host and port in scope, not just the primary application origin. A verdict on whether any sensitive value — credential, session token, PII — was observed in plaintext across the full login-to-logout traffic capture, with the exact request identified if so. For Weak Encryption, the specific primitive or construction identified (algorithm, mode, key length, randomness source) rather than a bare "weak crypto used." For the Padding Oracle, either a demonstrated decryption/encryption of a chosen ciphertext or an explicit note that no CBC-mode, application-controlled ciphertext was found to test against.

## Common false positives

- A TLS scanner listing a weak cipher suite from the server's advertised configuration as exploitable, when the server in fact refuses to complete a handshake using it — the suite is offered but never actually negotiated; confirm with a real handshake, not just the advertised list.
- A weak protocol version (e.g. TLS 1.0) flagged against the production hostname when it is only enabled on a staging or non-production vhost sharing the same certificate — verify the finding against the in-scope host itself, not a neighbour on the same IP.
- HTTPS everywhere on the main flow read as "no cleartext exposure," when a health-check endpoint, a webhook callback, or an internal service call still carries the same session token over plain HTTP.
- A "weak encryption" verdict based on encoding, not encryption — Base64 or hex is not a cipher, and mistaking one for the other overstates the finding.
- An apparent padding-oracle timing difference that is actually general server load noise, not a genuine validity signal — confirm with repeated, controlled requests before reporting.

## Evidence to capture

- The TLS scan output (protocol versions, cipher suites, certificate chain) for every host and port tested.
- The exact request/response pair showing sensitive data in a cleartext channel, with the channel (protocol, port, internal vs. external hop) identified.
- For Weak Encryption: the specific ciphertext, key length, or randomness sample that demonstrates the weakness.
- For the Padding Oracle: the request count and timing/response differential that proves the oracle, plus every forged token produced during exploitation, so each can be revoked at engagement close.

Feeds [[Evidence-and-Reporting-for-Web-Findings]].

## Coverage gaps

No coverage gaps in this category — all four cases resolve to a vault target.

## References

OWASP WSTG v4.2 §4.9 [Testing for Weak Cryptography](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/).

## Related

- [[Crypto-and-Configuration/Cryptographic-Flaws/Readme|Application-Layer Cryptographic Flaws]]
- [[Crypto-and-Configuration/Cryptographic-Flaws/Weak-Randomness-and-Token-Prediction|Weak Randomness and Token Prediction]]

## Navigation

Previous: [[WSTG-Error-Handling]] · Up: [[Methodology/Readme|Methodology]] · Next: [[WSTG-Business-Logic-Testing]]
