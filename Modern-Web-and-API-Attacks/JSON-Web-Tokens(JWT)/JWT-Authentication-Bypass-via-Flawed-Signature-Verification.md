# JWT Authentication Bypass via Flawed Signature Verification

https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-flawed-signature-verification

## Vulnerability type:

- Improper JWT signature verification (`alg: none` accepted)

### Impact:

- Full authentication bypass → admin access


## Step-by-Step (with reasoning)

### Identify the JWT

- After logging in, intercept:

```bash
GET /my-account
```

- Observe the session cookie:

```bash
Cookie: session=eyJraWQiOiJmODAxOTgzNy05YzQxLTRlZWQtYjdmNC0wYzIzNDZmMTBmMjYiLCJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJwb3J0c3dpZ2dlciIsImV4cCI6MTc2OTY4OTM5NCwic3ViIjoiYWRtaW5pc3RyYXRvciJ9.lVNnUq6cKufQ6q6cf-spgRp1R2YL7O8--gD0MWv4iARPzkGkDIbVlj1vjbylljMMyfwYXWcodTykpmTbmVkMRchH0J3D3h1RiELXny5E0CLMfE68U7UKVBGlePumrhxUmLBVsAEqxGCKgTiW5KsGZmmdbmsAWRCKG_52WMgmfe1myPAr2LzyBMEW-BEJzOOTl-y63c8D9ytylLax_A21bGyFvgxgtGCpwDJAxoL6r9N9QWjm2xNmvQaXv9H_w4dV3XN6ZYmfO4YPNGW3_2tzKvL0VtbP4YVm4QtwMD7Ete7QCW584FYeDO5Ytf-_vHpEh6cK8MnzS1hOPyTr-yi79A
```

> This is a JWT used directly for authentication.

### Inspect the JWT payload

- Double-click the payload in Burp

- Decode it in the Inspector

> You’ll see something like:

```json
{
  "sub": "wiener",
  "iat": 1706523456
}
```

#### Key insight:

- The application trusts the `sub` claim to determine who you are.

- Send this request to Repeater.


### Confirm access control

- Change the path:

  ```text
  /my-account → /admin
  ```
- Send the request

- Access denied — confirms:

> `/admin` is restricted to `administrator`

### Modify identity (payload tampering)

- Select the payload

- Change:

```json
"sub": "administrator"
```

- Click Apply changes

- Normally this should fail — unless signature verification is broken.

### Exploit flawed signature verification

- Select the header

- Change:

```json
"alg": "none"
```

- Click Apply changes

- Now the server is being told:

> “This token is unsigned — don’t verify it.”


### Remove the signature (critical)

- JWT format:

```text
header.payload.signature
```

* Remove the signature, but keep the trailing dot:

```text
header.payload.
```

> This produces a valid `alg:none` JWT.


### Send the request

* Send the modified request to:

  ```http
  GET /admin
  ```

- Result:

  - Admin panel loads successfully

  - Lab solved


## Why This Works (Exam Gold )

The application:

- Accepts `alg: none`
  
  - Does not enforce signature verification

  - Fully trusts JWT claims (like `sub`) for authorization

> So the attack chain is:

```text
JWT used for auth
→ alg not enforced
→ signature not required
→ payload fully attacker-controlled
→ privilege escalation
```

## Case study: "Psychic Signatures" — CVE-2022-21449 (Neil Madden, 2022)

`alg: none` is a server *choosing* to skip verification. CVE-2022-21449 is a different failure
mode entirely — the server's own ECDSA verifier accepts a signature that should never pass, on
any JWT, SAML assertion, or WebAuthn/FIDO response signed with it.

- **The bug.** ECDSA verification is defined over two values, `r` and `s`. Per the spec, step 1
  of verification must reject any signature where `r` or `s` is not in the range `[1, n-1]`. The
  Java 15–18 rewrite of `ECDSASignature` (before the April 2022 CPU) dropped that check. A
  signature where both `r = 0` and `s = 0` is accepted for **any** message under **any** public
  key.
- **Why zero verifies at all.** Verification reduces to checking `r == (s⁻¹ · [stuff]) mod n`.
  With `r = 0` the left side is `0`. Java computes the modular inverse `s⁻¹` as `s^(n-2) mod n`
  (Fermat's little theorem) — a formula that is undefined at `s = 0` but, implemented naively,
  just returns `0`. `0 == 0 × [anything]` is trivially true regardless of what the message or
  key actually are. A second missing check (rejecting the "point at infinity", which zeroed
  inputs produce) would have caught this independently — Java skipped that one too.
- **The forgery.** A blank 64-byte all-zero array — `header.payload.` + 64 zero bytes, base64url
  encoded — verifies as a valid signature over an attacker-chosen header and payload, against
  any ECDSA public key the token claims to be signed by. No key material, brute force, or
  algorithm-confusion trick required — just knowing the server uses `ES256`/`ES384`/`ES512` and
  vulnerable Java (15, 16, 17, or 18 before the 2022-04-19 CPU).
- **Blast radius beyond JWT.** The same forged-zero-signature trick applies to SAML assertions
  and X.509/TLS handshakes too — DER-encoded signatures (SAML's usual form) need a little extra
  encoding work over the raw IEEE P1363 form JWT uses, but the underlying flaw is identical. See
  [[SAML-Signature-Wrapping]] for the SAML signature-verification model this would bypass
  entirely if the SP's crypto library shells out to a vulnerable Java ECDSA implementation.
- **How it was found.** Google's Project Wycheproof test-vector suite — designed to catch
  exactly this class of edge-case verifier bug — flagged it immediately when pointed at Java 17.
  It is the standard sanity check to run against any custom or unfamiliar signature-verification
  stack before trusting it.
- **Testing checklist.** If the target's stack is Java 15–18 and unpatched: craft a token with
  the target `header`/`payload`, set the signature to 64 zero bytes (JWT) or the DER-encoded
  zero equivalent (SAML/X.509), and submit it. A verifier vulnerable to CVE-2022-21449 accepts
  it with no further interaction — this is a pure crypto-library bug, not a logic flaw in the
  application, so patching the JDK (or any dependency that bundles a vulnerable Java crypto
  provider) is the only fix; there is no application-level mitigation.

## Related
- [[JWT-Authentication-Bypass-via-Unverified-Signature]] — sibling signature-bypass variant
- [[JWT-Authentication-Bypass-via-Weak-Signing-Key]] — bypass via a brute-forceable key
- [[JSON-Web-Tokens(JWT)]] — JWT fundamentals
- [[jwt_tool]] — tooling to test these bypasses
- [[Authentication-Testing]] — broader auth-bypass testing
- [[SAML-Signature-Wrapping]] — the equivalent signature-verification trust model in SAML, and what a forged-zero ECDSA signature would bypass there

## References

- Neil Madden, *Psychic Signatures in Java*, 19 April 2022 — CVE-2022-21449 (ECDSA verification accepts an all-zero `r`/`s` signature on Java 15–18 before the April 2022 CPU). <https://neilmadden.blog/2022/04/19/psychic-signatures-in-java/>
