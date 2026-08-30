# Cryptographic Review Project

A capstone that inventories every place one application uses cryptography — tokens, passwords, cookies, links, signatures, transport — and audits each against what the primitive actually promises, because almost every real cryptographic finding is a correct algorithm used for the wrong job.

> [!warning] Authorized use only
> Run this only against the disposable targets described below, on an isolated host, bound to
> `127.0.0.1`. Several techniques here — padding-oracle decryption, token brute-forcing, hash
> cracking — are high-volume and destructive to availability, and their successful outcome is a
> forged credential. Lawful only against systems you own or are contracted in writing to test, and
> destroy every forged artefact when you finish.

**Type:** Capstone · **Targets:** DVWA plus one token-issuing application, plus the padding-oracle and JWT lab targets · **Difficulty:** Advanced · **Time:** ~10–14 h · **OWASP:** A02:2021

## Overview

"Cryptographic failure" sounds like it should mean a broken cipher. It almost never does. AES is fine. SHA-256 is fine. The findings you will actually write up are of a different shape entirely:

- A primitive that provides **confidentiality** used where **integrity** was needed — the whole of [[Practical-Labs/Lab-Padding-Oracle-Decryption|Lab: Padding Oracle Decryption]].
- A primitive that provides **integrity** used where **authentication** was needed — a signature verified without checking *who* signed.
- A **fast** hash used where a slow one was needed — password storage with SHA-256.
- A **predictable** value used where an unpredictable one was needed — a password-reset token from `mt_rand()`.
- A **secret** used in a place that leaks it — a key in the bundle, in the repository, in a log.
- A correct primitive with a **broken decision** around it — `alg: none` accepted, a signature verified against a key the attacker supplied.

So the review is not "which algorithms do they use?" It is: **for each use of cryptography, what property did the developer need, what property does this construction actually give, and where do those differ?** That question is the spine of this capstone.

### Threat model

Four security properties, four ways to get them wrong. Every finding you write should name which row it is.

| Property needed | Correct construction | The wrong construction people reach for | Consequence |
| --- | --- | --- | --- |
| **Confidentiality** | AEAD (AES-GCM, ChaCha20-Poly1305, libsodium, Fernet) | Unauthenticated CBC or ECB | Padding oracle, bit-flipping, block shuffling |
| **Integrity** | HMAC with a separate key, or an AEAD tag | `H(secret \|\| message)`, CRC, "it's encrypted so it can't be changed" | Length-extension, malleability |
| **Authentication of origin** | Signature verified against a *pinned* key with a *fixed* algorithm | Verifying against a key or algorithm named in the message | `alg` confusion, `jku`/`jwk` injection, SAML wrapping |
| **Unpredictability** | A CSPRNG (`secrets`, `/dev/urandom`, `crypto.randomBytes`) | `rand()`, `mt_rand()`, `Math.random()`, timestamps, sequential counters | Token prediction, session guessing, reset-link forgery |

Add the fifth, which cuts across all of them: **key management**. A perfect construction with a key in the Git history is worth nothing, and that is one of the most common real findings in this domain — [[Secure-Code-Review/Git-History-Secret-Mining|Git History Secret Mining]].

## Scope & Rules of Engagement

### Target selection

You need something that actually issues tokens, so combine:

- **DVWA** — for password storage (its user table stores MD5 hashes, which makes it an honest and unambiguous calibration case) and for the "remember me" cookie.
- **A JWT-issuing application** — Juice Shop, or the target from [[Modern-Web-and-API-Attacks/JSON-Web-Tokens(JWT)/PHP-JWT-Vulnerability-Lab|PHP JWT Vulnerability Lab]].
- **The padding-oracle lab target** from [[Practical-Labs/Lab-Padding-Oracle-Decryption|Lab: Padding Oracle Decryption]], which gives you a verified vulnerable construction to calibrate your oracle-detection technique against.
- **A PHP open-source application** where you hold the source, so the black-box observations can be settled against the code.

> [!important] Verification boundary
> The padding-oracle target's behaviour **was captured on this host** and is quoted verbatim in that
> lab — 6,844 oracle queries to recover the plaintext, 6,014 more to forge an administrator token.
> Everything said here about DVWA, Juice Shop and the PHP applications is **illustrative**. Confirm
> against your own instance and record the versions.

### Environment

```bash
ss -ltn | grep -E ':(3000|5000|8081)\b' || echo 'free'
docker run -d --name dvwa      -p 127.0.0.1:8081:80   vulnerables/web-dvwa
docker run -d --name juiceshop -p 127.0.0.1:3000:3000 bkimminich/juice-shop
```

Collect **at least 200 tokens** of every kind the application issues before you start analysing anything — session identifiers, reset tokens, CSRF tokens, API keys, invitation codes. Analysis of a handful of samples produces confident nonsense.

```bash
for i in $(seq 1 200); do
  curl -s -i http://127.0.0.1:8081/login.php | grep -i '^set-cookie' \
    | sed 's/.*PHPSESSID=\([^;]*\).*/\1/'
done > tokens.txt
sort -u tokens.txt | wc -l          # duplicates are themselves a finding
```

### Rules of engagement

| Item | Value for this capstone |
| --- | --- |
| In scope | Tokens, cookies, password storage, signed artefacts, transport configuration and key material of the loopback targets. |
| Out of scope | The TLS stack of anything you did not start. Cryptanalysis of the primitives themselves. |
| Permitted | `python3` (with `cryptography`), `curl`, `httpie`, `openssl`, `mitmproxy`, and the course's own lab scripts. |
| Prohibited | Any attack against a third party's key material. Publishing a recovered key or a forged token. |
| Volume discipline | Padding-oracle and brute-force work is thousands of requests. Run it only against your own container, and note the load in your report. |
| Time box | 10–14 hours. |
| Reset point | Recreate the containers between passes; a forged administrator token left valid will confuse later results. |
| Artefact disposal | Delete forged tokens, recovered keys and cracked hashes at the end, and clear them from shell history. |

> [!note] Tooling
> `hashcat`, `john`, `padbuster` and Burp are **not installed on the authoring host**. This capstone
> therefore uses `python3` and `openssl` throughout, and cites the tools' own documentation where
> they are the professional answer:
> [hashcat](https://hashcat.net/hashcat/), [John the Ripper](https://www.openwall.com/john/),
> [jwt_tool](https://github.com/ticarpi/jwt_tool) — the last of which the course covers in
> [[Modern-Web-and-API-Attacks/JSON-Web-Tokens(JWT)/jwt_tool|jwt_tool]].
> Writing the attacks by hand is the better exercise here anyway, because the finding is always
> about *which property is missing*, and a tool that says "vulnerable" does not tell you that.

## Methodology

### Pass 1 — Cryptographic inventory (~2 h)

List every artefact that is encrypted, hashed, signed, encoded or randomly generated. For each, record: where it is produced, where it is consumed, what it protects, how long it lives, and — critically — **which of the four properties the application is relying on**.

Candidates to hunt for:

- Session identifiers and "remember me" cookies.
- Password-reset and email-verification tokens.
- CSRF tokens.
- JWTs, SAML assertions, OAuth codes and state parameters.
- API keys and webhook signatures.
- Encrypted cookies and hidden form fields (ViewState, serialised state).
- Password hashes in storage.
- Anything base64-shaped in a URL or a header.

**Decode before concluding.** Base64 is not encryption, and a surprising proportion of "encrypted" tokens are base64 of JSON.

```bash
python3 - <<'PY'
import base64, sys, json
tok = "eyJ1c2VyIjoiY2FybG9zIiwicm9sZSI6ImN1c3RvbWVyIn0"
pad = tok + "=" * (-len(tok) % 4)
print(base64.urlsafe_b64decode(pad))
PY
```

Structure hints worth learning to recognise on sight: three dot-separated base64 segments is a JWT; a length that is an exact multiple of 16 after base64-decoding suggests a block cipher; a 32-character hex string is a hash or a UUID without dashes; a leading `gAAAAA` is Fernet; `{"$type"` or `O:8:` or `rO0AB` are serialisation formats, not crypto at all.

### Pass 2 — Randomness and predictability (~2 h)

For every token that must be unguessable, answer three questions in order.

**Is it unique?** `sort -u` your 200 samples. A repeat is a finding on its own.

**Is it structured?** Sort chronologically and look for a monotonic component, a shared prefix, an embedded timestamp, or a username. Convert to integers and difference consecutive values:

```python
vals = [int(t, 16) for t in open("tokens.txt").read().split()]
print([b - a for a, b in zip(vals, vals[1:])][:20])
```

Constant or small differences mean a counter or a low-entropy seed.

**Is it enough bits, from the right source?** Estimate the effective entropy — not the string length. A 32-character token drawn from a 16-character alphabet carries 128 bits at best and far fewer if part is a fixed prefix or a timestamp. Method in [[Session-Management/Session-Token-Entropy-Testing|Session Token Entropy Testing]], mechanisms and the classic seeding failures in [[Crypto-and-Configuration/Cryptographic-Flaws/Weak-Randomness-and-Token-Prediction|Weak Randomness and Token Prediction]].

If you have the source, settle it directly — `grep -rn 'mt_rand\|rand()\|uniqid\|Math.random\|new Random(' .` answers the question in seconds and gives you a `file:line` for the report.

### Pass 3 — Encrypted blobs and oracles (~3 h)

For each artefact you believe is encrypted:

1. **Determine the block size and mode.** Decoded length a multiple of 16 with no authentication tag suggests raw CBC or ECB. Identical plaintext blocks producing identical ciphertext blocks is ECB, and is testable by registering an account whose name contains a repeated 16-byte pattern.
2. **Test for malleability.** Flip one bit and observe. Four possible outcomes, each a different finding: a generic error (possibly a MAC, possibly a uniform error), a *distinguishable* padding error (**oracle**), a changed but accepted plaintext (**no integrity at all**), or a crash.
3. **If an oracle exists, confirm it properly** — a valid token returns one class, a bit-flipped token another, and the difference is reproducible. Then run the full attack from [[Practical-Labs/Lab-Padding-Oracle-Decryption|Lab: Padding Oracle Decryption]], including the CBC-R forgery half, because forgery is what makes it an authentication finding rather than a disclosure one.
4. **If it accepts modification without an oracle**, that is arguably worse and is frequently missed: CBC bit-flipping in the block *before* the interesting one lets you change plaintext without decrypting anything. [[Crypto-and-Configuration/Cryptographic-Flaws/ECB-and-CBC-Mode-Attacks|ECB and CBC Mode Attacks]].
5. **Check for length extension** wherever a signature looks like `H(secret || message)` — a hex digest of a Merkle–Damgård hash (MD5, SHA-1, SHA-256) appended to a message is the tell. [[Crypto-and-Configuration/Cryptographic-Flaws/Hash-Length-Extension-Attacks|Hash Length Extension Attacks]].

Remember the lesson from the padding-oracle lab's remediation section: against a *fixed* system, an oracle script does not error, it returns garbage quickly. Verify your oracle before trusting either a positive or a negative result.

### Pass 4 — Signed tokens and federated identity (~2.5 h)

Where the application verifies somebody else's signature, the finding is almost always in the **verification decision** rather than the algorithm.

For JWTs, work the full sequence and record each result: unverified signature, `alg: none`, HS/RS confusion, weak HMAC key, `jwk` header injection, `jku` header injection, `kid` path traversal or injection. Each has its own note under [[Modern-Web-and-API-Attacks/JSON-Web-Tokens(JWT)/Readme|JSON Web Tokens (JWT)]], and the guided drill is [[Practical-Labs/Lab-JWT-Algorithm-Confusion|Lab: JWT Algorithm Confusion]].

Beyond the signature itself, check the claims — `exp`, `nbf`, `aud`, `iss` — because a perfectly verified signature on a token the application should have rejected for being expired or issued for a different audience is still a full authentication bypass.

For SAML, the equivalents are signature wrapping, signature exclusion and comment injection: [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/SAML-Signature-Wrapping|SAML Signature Wrapping]] and its siblings. For OAuth, the `state` parameter is a cryptographic control and is frequently absent or unverified — [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/OAuth-State-CSRF-and-Account-Linking|OAuth State CSRF and Account Linking]].

### Pass 5 — Password storage and credential handling (~1.5 h)

Where you can see the stored hashes (you can in DVWA, and in any application whose source you hold), identify the algorithm and the parameters. The finding ladder, from worst upward: plaintext, unsalted fast hash, salted fast hash, single-iteration fast hash with a per-user salt, and finally a purpose-built KDF — bcrypt, scrypt, Argon2id, or PBKDF2 with a high iteration count.

DVWA stores MD5, which makes it a clean calibration case: a 32-character hex string with no salt component, and identical passwords producing identical hashes. Confirm that yourself rather than taking it on trust, and demonstrate the consequence with a small wordlist rather than a full crack. Context and the crack workflow are in [[Authentication-Testing/Offline-Password-Cracking|Offline Password Cracking]].

Also check: whether the password is transmitted over an encrypted channel ([[Authentication-Testing/Testing-for-Credentials-Transported-over-an-Encrypted-Channel|Testing for Credentials Transported over an Encrypted Channel]]), whether it appears in a `GET` query string or a log, whether password comparison is constant-time, and whether the reset flow reveals whether an account exists.

### Pass 6 — Key management and transport (~1.5 h)

The pass that most often produces the highest-severity finding in this whole capstone, and the one people skip because it feels like configuration rather than cryptography.

- **Search for key material** in the client bundle, in configuration served by the web server, in `.git`, in backup files, in error pages. [[Secure-Code-Review/Git-History-Secret-Mining|Git History Secret Mining]], [[Recon-and-Mapping/API-Keys---KeyHacks|API Keys — KeyHacks]], and [[Crypto-and-Configuration/Directory-Listing-and-Exposed-Files|Directory Listing and Exposed Files]].
- **Check for default or example keys.** A JWT signed with `secret`, `changeme` or a framework's documented sample key is a complete bypass and takes one attempt to confirm.
- **Ask whether one key does several jobs.** The same secret signing tokens, encrypting cookies and authenticating webhooks means a leak anywhere is a compromise everywhere.
- **Ask how a key would be rotated.** If the answer is "it cannot be", write that down — it is the finding that determines the severity of every other finding here.
- **Transport**: HSTS ([[Crypto-and-Configuration/HTTP-Security-Response-Headers/HSTS|HSTS]]), `Secure` on cookies ([[Session-Management/Cookie-Attributes|Cookie Attributes]]), and whether anything sensitive is served over plain HTTP before the redirect.

### Pass 7 — Rate by property, then write up (~1.5 h)

Severity in this domain follows the property, not the algorithm. Order roughly:

1. **Forgery** — the attacker mints valid credentials. Always critical; it is authentication bypass with extra steps.
2. **Key exposure** — everything downstream of the key is compromised, including artefacts already issued.
3. **Decryption of sensitive material** — depends on what is inside.
4. **Predictable tokens** — severity scales with what the token authorises and how long it lives.
5. **Weak password storage** — severe on breach, requires a breach.
6. **Missing transport controls** — real, and usually the easiest to fix.

Write each finding as: the property the developer needed, the property the construction provides, the gap, and the concrete consequence. That framing survives contact with a developer who will otherwise reply "but we use AES-256".

## Deliverables

1. **Cryptographic inventory** — every artefact, its purpose, its construction, and the property it is relied upon to provide.
2. **Randomness analysis** — sample sets, uniqueness, structural observations and an entropy estimate per token type, with the method shown so a reviewer can check it.
3. **Oracle and malleability test log** — for each encrypted artefact, what happened when a bit was flipped, including the negative results.
4. **Signature verification matrix** — each attack in Pass 4 against each signed artefact, with the observed result.
5. **Key exposure register** — every secret found, where, and whether it is live.
6. **Findings report** — using [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]], each finding stating the needed-versus-provided property.
7. **Migration plan** — for each broken construction, the replacement, and the migration path for artefacts already issued. Cryptographic remediation is uniquely painful because old tokens and old hashes still exist; a report that ignores that is not actionable.

## Assessment Criteria

| Criterion | Developing | Competent | Strong |
| --- | --- | --- | --- |
| **Inventory** | Session cookie only. | Every token, hash and signed artefact catalogued. | Purpose and relied-upon property recorded per artefact. |
| **Randomness** | "Looks random." | 200+ samples, uniqueness and structure checked. | Entropy estimated with the method shown; source confirmed in code where available. |
| **Encryption analysis** | "It is encrypted." | Mode inferred; malleability tested. | Oracle confirmed and exploited, including forgery, or absence positively demonstrated. |
| **Signature analysis** | Signature present, assumed fine. | The standard attack set run. | Claims validated too; the verification *decision* examined, not just the algorithm. |
| **Key management** | Not examined. | Bundle and repository searched. | Rotation, reuse and blast radius assessed and stated. |
| **Severity reasoning** | Rated by algorithm name. | Rated by impact. | Rated by property gap, with forgery separated from disclosure. |
| **Remediation** | "Use AES-256." | Correct primitive named. | Migration path for already-issued artefacts included. |

## Extensions

- **Build the fixed version.** Take one broken construction, implement the correct one, and run your own attack against both. The padding-oracle lab's remediation section shows what a successful "the attack now returns garbage" result looks like — reproduce that experience on a construction you found yourself.
- **Write the detections.** Padding-oracle probing has an unmistakable log signature (99% error rate on one endpoint); token brute-forcing has another. Take them into [[Mini-Projects/Detection-Engineering-Project|Detection Engineering Project]].
- **Audit the dependency layer.** Which crypto libraries does the target use, at which versions, and are any of the constructions deprecated by the library's own documentation? [[Secure-Code-Review/Dependency-and-SCA-Review|Dependency and SCA Review]].
- **Assess a second application and compare.** The most instructive outcome is discovering that two products in the same organisation made opposite choices, which turns individual findings into a standards recommendation.

## References

- [OWASP Top 10 2021 — A02: Cryptographic Failures](https://owasp.org/Top10/A02_2021-Cryptographic_Failures/)
- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [OWASP JSON Web Token for Java / JWT Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)
- [OWASP Transport Layer Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html)
- [RFC 7519 — JSON Web Token](https://www.rfc-editor.org/rfc/rfc7519) and [RFC 8725 — JWT Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725) (IETF)
- [SAML 2.0 specifications](https://www.oasis-open.org/standards/) (OASIS)
- [NIST SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final) · [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) · [NIST SP 800-63B — Digital Identity Guidelines](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [Python `cryptography` documentation](https://cryptography.io/en/latest/) · [libsodium](https://doc.libsodium.org/)

## Related

- [[Crypto-and-Configuration/Cryptographic-Flaws/Readme|Cryptographic Flaws]] — the module supplying most of this capstone's techniques.
- [[Crypto-and-Configuration/Cryptographic-Flaws/Cryptographic-Vulnerabilities|Cryptographic Vulnerabilities]] — the taxonomy behind the property table.
- [[Practical-Labs/Lab-Padding-Oracle-Decryption|Lab: Padding Oracle Decryption]] — the guided drill for Pass 3, and the source of the only captured results quoted here.
- [[Practical-Labs/Lab-JWT-Algorithm-Confusion|Lab: JWT Algorithm Confusion]] — the guided drill for Pass 4.
- [[Session-Management/Session-Token-Entropy-Testing|Session Token Entropy Testing]] — the method behind Pass 2.
- [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/Readme|OAuth, SAML and SSO Attacks]] — the federated half of Pass 4.
- [[Mini-Projects/Authentication-and-Session-Audit|Authentication and Session Audit]] — the identity surface this capstone's token findings feed into.
- [[Mini-Projects/Detection-Engineering-Project|Detection Engineering Project]] — turning oracle probing into a log rule.
- [[Mini-Projects/Remediation-Verification-Project|Remediation Verification Project]] — confirming a crypto fix actually replaced the construction rather than hiding the error.
- [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]] — the finding template used here.
- [[Mini-Projects/Readme|Mini Projects]] — capstone index and shared engagement guidance.

## Navigation

- **Home:** [[Readme|Course Home]]
