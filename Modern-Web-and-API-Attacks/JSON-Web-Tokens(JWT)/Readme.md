# JSON Web Tokens (JWT)

This sub-module covers JWT anatomy, signing algorithms, and the full family of authentication bypasses that arise when a server mishandles signature verification or lets the attacker choose the verification key.

> [!info] Sub-module hub
> Part of the **[[Modern-Web-and-API-Attacks/Readme|Modern Web & API Attacks]]** module.

## Overview

A JWT is three Base64URL segments joined by dots: a header naming the algorithm, a payload of claims, and a signature over the first two. Nothing in the payload is encrypted — it is *encoded*, readable by anyone holding the token — so the whole security model rests on one question: **does the server verify the signature with a key it actually trusts?** Every attack in this folder is a different way of answering "no".

The bypasses sort cleanly by root cause, and that ordering is the fastest way to learn them. First, verification may simply not happen: [[JWT-Authentication-Bypass-via-Unverified-Signature]] edits `sub` and leaves the original signature byte-for-byte intact, because the server never compares them. Second, verification may be *opt-out*: [[JWT-Authentication-Bypass-via-Flawed-Signature-Verification]] sets `alg` to `none` and truncates the token to `header.payload.`, telling a permissive library there is nothing to check. Third, the key may be guessable: [[JWT-Authentication-Bypass-via-Weak-Signing-Key]] cracks a weak HS256 secret offline with Hashcat or John — no rate limiting applies — then re-signs arbitrary claims. Fourth, and most instructive, the attacker may *supply* the key: [[JWT-Authentication-Bypass-via-JWK-Header-Injection]] embeds a self-generated public key in the token's own `jwk` header, [[JWT-Authentication-Bypass-via-jku-Header-Injection]] points `jku` at an attacker-hosted JWK Set, and [[JWT-Authentication-Bypass-via-kid-Header-Path-Traversal]] traverses `kid` to a predictable file such as `/dev/null` so the token can be signed with a known null-byte secret. The last three break no cryptography at all — they are logic flaws in *key trust*.

Around that bypass series sit the supporting notes. [[JSON-Web-Tokens(JWT)]] is the fundamentals reference: structure, registered/public/private claims, the HS/RS/ES/PS algorithm families, the `none` pseudo-algorithm, verification order, and the Burp JWT Editor extension. [[Cookies-vs-Sessions-vs-Authentication-Tokens-(JWT)]] compares the three state mechanisms side by side — including a scaling/revocation/XSS/CSRF trade-off table and a recommended hybrid design — and is the note to read before arguing in a report that a client should or should not be stateless. [[PHP-JWT-Vulnerability-Lab]] builds a deliberately weak Firebase `php-jwt` application locally (hardcoded HS256 secret, tokens echoed to the page, token accepted as a GET parameter) so you can attack something you issued yourself before touching a hosted lab.

This is the strongest topic in the course. [[jwt_tool]] completes it on the command line: install steps, a flag reference covering the `-M` scanning modes and `-X` exploit modes, the capture → decode → pick-the-flaw → forge-and-replay workflow, and a troubleshooting table. Its flag reference is drawn from the project's own documentation rather than local `--help` output, because jwt_tool is not installed on the authoring host — the note says so and tells you to confirm with `python3 jwt_tool.py -h` after installing. Between it and the Burp JWT Editor workflow in the lab notes, both paths are documented. You should already be comfortable with Burp Repeater and Base64 before starting here.

## Learning Objectives

By the end of this sub-module you will be able to:

- Decode a JWT by hand and explain precisely why the payload offers no confidentiality.
- Map each header field (`alg`, `kid`, `jwk`, `jku`) to the bypass class it enables, and choose tests from what the header actually contains.
- Exploit a missing signature check without disturbing the original signature — the discipline that makes or breaks the first lab.
- Craft a valid `alg:none` token, including the trailing-dot detail that trips most testers.
- Crack a weak HS256 secret offline and convert it into a Burp symmetric JWK for re-signing.
- Sign tokens with an attacker-controlled key and get the server to trust it via embedded `jwk`, hosted `jku`, or a traversed `kid`.
- Stand up the local PHP JWT lab and demonstrate the same flaws against code you can read.
- Recommend concrete fixes: server-side algorithm allow-listing, a pinned key store, rejection of token-supplied key material, and validation of `exp`, `iss` and `aud`.

## Topics Covered

This sub-module contains **10 notes**.

| Note | Topic |
| --- | --- |
| [[JSON-Web-Tokens(JWT)]] | Fundamentals — three-part structure with worked Base64 decodes, claim types, HS/RS/ES/PS algorithm families and the `none` pseudo-algorithm, verification steps, the Burp JWT Editor extension, and a weak-secret Hashcat example. |
| [[Cookies-vs-Sessions-vs-Authentication-Tokens-(JWT)]] | Side-by-side comparison of cookies, server-side sessions and JWTs: what each stores, cookie attributes (`HttpOnly`/`Secure`/`SameSite`), scaling and revocation trade-offs, a feature matrix, a pentest checklist for each, and a recommended hybrid design. |
| [[JWT-Authentication-Bypass-via-Unverified-Signature]] | PortSwigger lab — the server never checks the signature; edit `sub` to `administrator` and leave the signature untouched. Emphasises *not* re-signing, and includes report-ready impact and fix wording. |
| [[JWT-Authentication-Bypass-via-Flawed-Signature-Verification]] | PortSwigger lab — set `alg` to `none`, tamper the payload, and strip the signature while keeping the trailing dot so the library treats the token as unsigned. |
| [[JWT-Authentication-Bypass-via-Weak-Signing-Key]] | PortSwigger lab — brute-force a weak HS256 secret offline with Hashcat (`-m 16500`) or John against a public JWT secrets list, Base64 it into a Burp symmetric JWK, and re-sign a forged token. |
| [[JWT-Authentication-Bypass-via-JWK-Header-Injection]] | PortSwigger lab — generate an RSA key in the JWT Editor, use the *Embedded JWK* attack to place your public key in the token header, and have the server verify with the key you supplied. Includes a root-cause comparison table. |
| [[JWT-Authentication-Bypass-via-jku-Header-Injection]] | PortSwigger lab — host a JWK Set containing your public key on the exploit server, set `jku` to that URL and align the `kid`, then sign with the matching private key. |
| [[JWT-Authentication-Bypass-via-kid-Header-Path-Traversal]] | PortSwigger lab — point `kid` at `../../../../../../../dev/null` via path traversal and sign the token with a Base64-encoded null byte as the symmetric key. |
| [[PHP-JWT-Vulnerability-Lab]] | Self-hosted lab — Composer plus Firebase `php-jwt` setup, a basic encode/decode example, and a deliberately weak login endpoint (hardcoded secret, plaintext user map, token accepted via GET) with an HTML front end and `curl` test commands. |
| [[jwt_tool]] | The command-line JWT attack toolkit — install, a flag reference covering `-M` scanning modes, `-T` tamper, `-C` cracking and `-X` exploit modes, where it fits against Burp's JWT Editor, detection signals, and a troubleshooting table. |

## Practical Labs

> [!note] Hands-on labs
> Six of these notes are complete PortSwigger Web Security Academy walkthroughs and one is a build-it-yourself lab, so this folder is already the module's practical core. Suggested run order: build [[PHP-JWT-Vulnerability-Lab]] first and crack a secret you chose yourself, then work the PortSwigger series by root cause — [[JWT-Authentication-Bypass-via-Unverified-Signature]] → [[JWT-Authentication-Bypass-via-Flawed-Signature-Verification]] → [[JWT-Authentication-Bypass-via-Weak-Signing-Key]] → [[JWT-Authentication-Bypass-via-JWK-Header-Injection]] → [[JWT-Authentication-Bypass-via-jku-Header-Injection]] → [[JWT-Authentication-Bypass-via-kid-Header-Path-Traversal]]. Repeat each lab a second time *without* the walkthrough open; the goal is to read a header and know which attack it invites. Install the **JWT Editor** BApp before you start — every lab note assumes it. For a self-contained forging exercise outside the Academy, the course-wide `Practical-Labs/` collection holds [[Practical-Labs/Lab-JWT-Algorithm-Confusion|Lab: JWT Algorithm Confusion]], which builds an RS256 token service you own and turns it into an HS256 key-confusion bypass.

## Best Practices

- **Read the header first.** `alg`, `kid`, `jwk` and `jku` narrow six possible attacks down to one or two before you spend a single request.
- **Baseline the privileged endpoint** with your normal token and confirm it is refused, so a later success actually means something.
- **Never re-sign during an unverified-signature test.** Editing the payload and clicking *Sign* out of habit is the single most common reason that lab "fails".
- **Keep "Don't modify header" checked** when signing in the JWT Editor for the `jku` and `kid` labs, or your carefully crafted header is overwritten.
- **Match `kid` values exactly** between the token header and the key you published — a mismatched `kid` fails silently and looks like a broken exploit.
- **Prefer offline cracking on a captured token** for HS256; there is no rate limiting on verification you perform yourself.
- **Escalate through a claim the application acts on** (`sub`, `role`, `is_admin`), then reach a genuinely privileged function to demonstrate impact.
- **Check `exp`, `iss` and `aud` handling separately** from signature handling — a perfectly verified token that is never expired or audience-checked is still a finding.

## Security Considerations

> [!warning] A forged JWT is a working credential for someone else's account
> Every technique here produces a token that authenticates you as another user, typically an administrator, and it stays valid until it expires or the signing key is rotated. Test only within an authorised scope, use disposable lab accounts, and treat any secret you crack or key you forge as client-confidential material.

- **Do not act destructively to prove access.** The labs instruct you to delete `carlos`; on a real engagement, capture evidence of reaching the admin function and stop there.
- **Take down hosted key material.** A JWK Set left on an exploit server is a standing authentication backdoor for anyone who finds the URL — remove it when the test ends.
- **Report cracked secrets for immediate rotation** and store them like any other client credential; never paste them into notes, tickets or repositories.
- **Note the blast radius.** A shared HS256 secret often signs tokens for several services, so one cracked key can mean cross-service impersonation.
- **Defensive framing for the report:** allow-list algorithms server-side rather than reading `alg` from the token, resolve verification keys only from a pre-registered key store, ignore `jwk`/`jku`/`x5u` entirely, treat `kid` as an opaque lookup key with no filesystem semantics, use high-entropy secrets for HMAC, keep `exp` short, and validate `iss` and `aud` on every request.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Tampered token returns 401 with the signature untouched | The signature genuinely is verified — this is not the unverified-signature case. Move to a key-trust attack based on what the header exposes. |
| `alg:none` token rejected | The trailing dot is missing. The token must be `header.payload.` with an empty third segment, and `alg` must be lower-case `none` for libraries that compare literally. |
| JWT Editor refuses to sign with your cracked secret | It expects a JWK. Generate a new symmetric key, replace `k` with the Base64 of the secret, save the key, then sign. |
| Hashcat finds nothing for an HS256 token | The secret is absent from your wordlist, or the token is not HMAC-signed — confirm `alg` is an `HS*` value; `RS*`/`ES*` cannot be cracked this way. |
| Embedded-JWK attack still returns 401 | The server uses a pinned key store and ignores `jwk` — expected, and itself worth reporting as correct behaviour. Try `jku` and `kid` before concluding the token is safe. |
| `jku` token rejected despite a reachable exploit page | The `kid` in the header does not match the `kid` in the hosted JWK Set, the exploit was not stored after editing, or the header was overwritten at signing time. |
| `kid` traversal has no effect | The application looks `kid` up in a database or map rather than on disk, so there is no path to traverse; the null-byte-secret trick only works when `kid` resolves to a readable file. |
| PHP lab returns a blank page or autoload error | `composer require firebase/php-jwt` was not run inside the project directory, so `vendor/autoload.php` does not exist — re-run it from the lab folder. |

## References

- [PortSwigger — JWT attacks](https://portswigger.net/web-security/jwt)
- [PortSwigger — JWT Editor BApp](https://portswigger.net/bappstore/26aaa5ded2f74beea19e2ed8345a93dd)
- [RFC 7519 — JSON Web Token (JWT)](https://datatracker.ietf.org/doc/html/rfc7519)
- [RFC 7515 — JSON Web Signature (JWS)](https://datatracker.ietf.org/doc/html/rfc7515)
- [RFC 7517 — JSON Web Key (JWK)](https://datatracker.ietf.org/doc/html/rfc7517)
- [RFC 8725 — JSON Web Token Best Current Practices](https://datatracker.ietf.org/doc/html/rfc8725)
- [ticarpi/jwt_tool](https://github.com/ticarpi/jwt_tool)
- [wallarm/jwt-secrets — JWT secret wordlist](https://github.com/wallarm/jwt-secrets)
- [firebase/php-jwt](https://github.com/firebase/php-jwt)

## Related Notes

- [[Authentication-Testing]] — the wider authentication test plan these token bypasses belong to.
- [[Session-Management/Session-Management|Session Management]] — the stateful model JWTs replace; needed to reason about revocation and logout.
- [[Cookies]] — cookie attributes matter whenever a JWT is delivered in a cookie rather than an `Authorization` header.
- [[Cookies-vs-Sessions]] — the cookie-versus-server-session half of the comparison, without the token layer.
- [[Burp-Suite]] — proxy, Repeater and the JWT Editor extension used in every lab here.
- [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/Readme|OAuth, SAML & SSO Attacks]] — an OIDC `id_token` is a JWT, so every attack here applies to the SSO layer too.
- [[Modern-Web-and-API-Attacks/Readme|Modern Web & API Attacks]] — parent module hub and map of content

## Navigation

- **Home:** [[Modern-Web-and-API-Attacks/Readme|Modern Web & API Attacks]]
