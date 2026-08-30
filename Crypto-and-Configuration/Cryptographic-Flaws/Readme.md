# Application-Layer Cryptographic Flaws

This sub-module covers how attackers abuse cryptography *as an application wires it up* — cookies, signed parameters, reset tokens and JWTs — rather than by breaking the underlying algorithms.

> [!info] Sub-module hub
> Part of the **[[Crypto-and-Configuration/Readme|Cryptography & Configuration]]** module.

## Overview

Real applications almost never fall to cryptanalysis. They fall to integration mistakes: the wrong mode of operation, a reused or attacker-supplied IV, encryption without authentication, a Merkle–Damgård hash pressed into service as a MAC, a token derived from the clock, or a JWT library asked to trust the algorithm named in the token it is verifying. Each of these turns into a practical, repeatable primitive — decrypt this cookie, forge that signature, mint an admin token — with no key material required.

[[Cryptographic-Vulnerabilities]] is the overview and works through that catalogue in attack order. It opens with the triage step that saves the most time (deciding whether the blob is encrypted at all), then moves through ECB pattern leakage and byte-at-a-time decryption, CBC bit-flipping and IV manipulation, PKCS#7 padding oracles, hash length extension, predictable randomness in session and reset tokens, and finally JWT cryptographic flaws — `alg: none`, HS256/RS256 key confusion, and offline HMAC secret cracking. It closes with a quick triage checklist that maps an observed artefact to the attack it implies.

Four per-technique notes then take those sections apart with runnable code. [[Crypto-and-Configuration/Cryptographic-Flaws/ECB-and-CBC-Mode-Attacks|ECB and CBC Mode Attacks]] covers determinism and malleability as the respective vulnerabilities, IV misuse, ECB cut-and-paste privilege escalation, byte-at-a-time secret recovery, bit-flipping through the preceding ciphertext block, and surgical edits through the IV. [[Crypto-and-Configuration/Cryptographic-Flaws/Padding-Oracle-Attacks|Padding Oracle Attacks]] derives the recovery arithmetic from the CBC decryption identity and builds both a hand-written decryptor and a forger, then repeats the run with `padbuster` and `python-paddingoracle`. [[Crypto-and-Configuration/Cryptographic-Flaws/Hash-Length-Extension-Attacks|Hash Length Extension Attacks]] computes glue padding byte by byte, ships a self-contained forger, and shows why HMAC is untouched. [[Weak-Randomness-and-Token-Prediction]] sets an entropy budget and then breaks each generator in turn — Mersenne Twister untempering, `java.util.Random`'s 48-bit LCG, and time-seeded generators that need no observed outputs at all.

This is one of the highest-value areas of the course for white-box work: a crypto flaw discovered in source is usually a complete authentication bypass, which is exactly the shape of an OSWE chain.

You should already understand block ciphers at a structural level (blocks, modes, IVs, padding) and be able to write a short Python request loop. No mathematics beyond XOR is required.

## Learning Objectives

By the end of this sub-module you will be able to:

- Separate encoding from encryption in seconds and tamper directly with tokens that were never protected.
- Detect ECB mode from repeated ciphertext blocks and recover an appended secret through a chosen-plaintext oracle.
- Flip targeted plaintext bits through the preceding ciphertext block or the IV when no integrity check is present.
- Identify a padding oracle from error, status, timing, or redirect differences and use it to decrypt and to forge ciphertext.
- Forge a valid MAC for extended data when the signature is `hash(secret || message)`.
- Judge whether a session ID, reset token, or API key has adequate entropy, and predict values from time-seeded or non-cryptographic generators.
- Attack JWT verification via algorithm confusion, unsigned tokens, and weak-secret cracking.
- Recommend the correct fix for each flaw — AEAD, encrypt-then-MAC, HMAC, CSPRNG, server-side algorithm pinning.

## Topics Covered

This sub-module contains **5 notes**.

| Note | Topic |
| --- | --- |
| [[Cryptographic-Vulnerabilities]] | The overview catalogue: encoding-vs-encryption triage, AES-ECB pattern leakage and byte-at-a-time secret recovery, CBC bit-flipping and IV manipulation, PKCS#7 padding oracles with a `padbuster` workflow, hash length extension with `hashpump`/`hashpumpy`, weak and predictable randomness in tokens and reset links, and JWT flaws (`alg: none`, HS256/RS256 key confusion, HMAC secret cracking) — each section paired with its remediation, plus a closing triage checklist. |
| [[Crypto-and-Configuration/Cryptographic-Flaws/ECB-and-CBC-Mode-Attacks\|ECB and CBC Mode Attacks]] | The mode itself as the vulnerability — ECB determinism, CBC malleability, IV misuse — worked through five attacks: ECB cut-and-paste privilege escalation, ECB byte-at-a-time secret recovery, CBC bit-flipping through the preceding ciphertext block, surgical IV manipulation with no collateral damage, and IV reuse. |
| [[Crypto-and-Configuration/Cryptographic-Flaws/Padding-Oracle-Attacks\|Padding Oracle Attacks]] | The CBC decryption identity, byte-at-a-time recovery of the intermediate value, the one false positive that matters, encryption through the oracle, a lab target with automated decryption and hand-forged ciphertext, the `padbuster` and `python-paddingoracle` workflows, and the POODLE protocol-layer variant. |
| [[Crypto-and-Configuration/Cryptographic-Flaws/Hash-Length-Extension-Attacks\|Hash Length Extension Attacks]] | The Merkle–Damgård pipeline, what the attacker needs and does not need, the last-wins parser assumption, which hash functions are affected, glue padding computed byte by byte, a self-contained forger, `hashpump` and `hash_extender`, SHA-256 behaving identically, and why HMAC does not budge. |
| [[Weak-Randomness-and-Token-Prediction]] | Entropy budgets and what each generator costs to break — Mersenne Twister untempering, `java.util.Random` as a 48-bit LCG, time-seeded generators needing no outputs — worked against PHP `uniqid()` and `mt_rand()`, Python `random`, `java.util.Random`, V8 `Math.random()`, and sequential or structured identifiers. |

## Practical Labs

> [!note] Hands-on labs
> There is no separate lab note in this folder yet — each per-technique note carries its own runnable target and attack script, and the course-wide vulnerable application catalogue is the interim target list. Build the oracles yourself — it is the fastest way to internalise them. Write a tiny endpoint that returns `ECB(AES, your_input || secret)` and recover the secret one byte at a time; switch it to unauthenticated CBC and promote yourself by editing the previous block, then by editing the IV; add a distinguishable padding failure and decrypt a token with your own oracle before repeating it with `padbuster`. For signatures, sign `secret || data` with SHA-1 and extend it. For tokens, generate a few hundred values from a time-seeded generator and confirm you can predict the next one. [[PHP-JWT-Vulnerability-Lab]] and the JWT bypass labs under [[JSON-Web-Tokens(JWT)]] cover the token half against ready-made targets.

## Best Practices

- Always triage before attacking: decode, measure length against 8- and 16-byte block sizes, and check whether identical inputs yield identical outputs.
- Instrument the target with a known plaintext you control before manipulating anything — you cannot exploit a block layout you have not mapped.
- Automate byte-at-a-time and oracle attacks in a script with resumable state; they involve thousands of requests and manual repetition invites mistakes.
- Distinguish the oracle signal precisely (exact string, status code, response length, or timing) and assert on it in code rather than eyeballing responses.
- When brute-forcing an unknown secret length or a timestamp window, iterate a bounded range and log every attempt so a near-miss is recoverable.
- Confirm each primitive in isolation — decrypt first, then forge — before chaining it into a privilege-escalation exploit.
- In a white-box review, read the key management path as well as the algorithm: hardcoded keys, keys committed to the repository, and keys shared across environments are findings in their own right.

## Security Considerations

> [!warning] These attacks produce authentic-looking credentials
> Every technique here ends in a token the application trusts completely. Actions performed with a forged admin cookie are attributed to a real user in the target's logs, and recovered signing keys compromise every session the application has ever issued. Only run these against systems you are explicitly authorised to test, and treat any recovered key material as a live credential.

- Padding-oracle and byte-at-a-time attacks generate very large request volumes — agree limits with the client and prefer a non-production copy.
- Offline cracking of a captured JWT is still an attack on the client's secrets; handle the token file and any cracked key under the engagement's data-handling rules.
- Record every forged artefact you issue so it can be invalidated at engagement close, and never leave a self-minted privileged account behind.
- Report the structural fix, not just the exploit: authenticated encryption (AES-GCM) rather than raw ECB/CBC, encrypt-then-MAC where AEAD is not available, HMAC instead of `hash(secret‖msg)`, a CSPRNG with at least 128 bits of entropy for every security-relevant value, single-use expiring reset tokens bound to the user, and a server-side algorithm allow-list for JWT verification.
- A generic, identical error for every decryption failure is what closes a padding oracle — call it out explicitly, because developers frequently "fix" it by changing only the message text.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Base64 decode yields binary noise | It probably is encrypted — measure the length for a block-size multiple and move to mode analysis instead of tampering the plaintext. |
| No repeated blocks in a suspected ECB blob | The plaintext contains no repeated aligned run; submit a long repeated string of your own and look again. |
| Byte-at-a-time recovery stalls after the first block | Your padding offset drifted — recompute alignment for each recovered byte rather than assuming a fixed prefix. |
| Bit-flip changes the wrong bytes | You are editing the wrong block; the edit lands in the *next* plaintext block, and block 0 is edited through the IV. |
| Flipped token is rejected outright | An integrity check (MAC or AEAD tag) is present — the bit-flipping path is closed, so pivot to key or logic weaknesses. |
| `padbuster` marks every response valid or every response invalid | The error signature is not distinguishing anything; capture a known-bad response, pin the exact string or status, and re-run. |
| Padding oracle works but forged plaintext is garbage | Wrong block size or encoding option; confirm 8 vs 16 bytes and the correct Base64/hex encoding before forging. |
| Length-extension MAC rejected by the server | Wrong secret length (iterate the plausible range) or the glue padding was mangled — URL-encode the extended message exactly as produced. |
| Token entropy "looks fine" by eye | Sample far more values and analyse them properly (Burp Sequencer or an entropy script); structure is rarely visible in a handful of samples. |
| `alg: none` and key-confusion attempts both return 401 | The library pins the expected algorithm server-side; move to secret cracking, key disclosure, or claim abuse. |

## References

- [OWASP Web Security Testing Guide — Testing for Weak Cryptography](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/)
- [OWASP Cheat Sheet Series — Cryptographic Storage](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [OWASP Cheat Sheet Series — JSON Web Token for Java](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)
- [OWASP Cheat Sheet Series — Secrets Management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)
- [RFC 8725 — JSON Web Token Best Current Practices](https://datatracker.ietf.org/doc/html/rfc8725)
- [PortSwigger Web Security Academy — JWT attacks](https://portswigger.net/web-security/jwt)

## Related Notes

- [[Cryptographic-Vulnerabilities]] — the overview catalogue the four per-technique notes expand on.
- [[JSON-Web-Tokens(JWT)]] — token anatomy and the dedicated JWT bypass labs.
- [[jwt_tool]] — the tooling used for JWT tampering, key confusion, and secret cracking.
- [[Session-Management-Vulnerabilities]] — where predictable or forgeable tokens turn into account takeover.
- [[Authentication-Testing]] — reset flows and login logic that these primitives break.
- [[Authentication-Testing/Offline-Password-Cracking|Offline Password Cracking]] — the cracking workflow reused against weak HMAC secrets.
- [[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization|Insecure Deserialization]] — the other place where a trusted opaque blob becomes code execution.
- [[Crypto-and-Configuration/Readme|Cryptography & Configuration]] — parent module hub

## Navigation

- **Home:** [[Crypto-and-Configuration/Readme|Cryptography & Configuration]]
