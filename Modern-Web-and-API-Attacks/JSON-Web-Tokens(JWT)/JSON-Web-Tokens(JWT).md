# JSON Web Tokens (JWT)

- JWT (JSON Web Token) is a compact, URL-safe token format used to securely transmit claims between two parties. JWTs are commonly used for authentication and authorization in modern web applications, APIs, and microservices.

## JWTs are:

- Stateless

- Compact

- Digitally signed (and optionally encrypted)

- Easy to verify without server-side session storage

## JWTs use:

- JWS (JSON Web Signature) for signing

- JWE (JSON Web Encryption) for encryption (less common)


## JWT Structure

- A JWT consists of three Base64URL-encoded parts, separated by dots (`.`):

```text
Header.Payload.Signature
```

- Example JWT

```json
eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJleGFtcGxlLm9yZyIsImF1ZCI6ImV4YW1wbGUuY29tIiwiaWF0IjoxNzI1OTYyNjY4LCJleHAiOjE3MjU5NjYyNjgsInVzZXJuYW1lIjoiYWRtaW4ifQ.VihfU6AtvYKvoAVPCJiZa23lPNoROdOcZodxxZVlcdM
```


### 1. Header

- The header contains metadata about the token:

  - Token type (`JWT`)

   - Signing algorithm (`alg`)

- Decode Header

```bash
echo -n "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9" | base64 --decode
```

- Decoded Header

```json
{
  "typ": "JWT",
  "alg": "HS256"
}
```


### 2. Payload (Claims)

- The payload contains claims about the user and token metadata.

#### Claim Types

- Registered claims

- Standard fields such as:

  - `iss` (issuer)
  
  - `sub` (subject)
  
  - `aud` (audience)
  
  - `exp` (expiration)
  
  - `iat` (issued at)

- Public claims : Publicly defined, collision-resistant claims

- Private claims : Custom application-specific claims

- Decode Payload

```bash
echo -n "eyJpc3MiOiJleGFtcGxlLm9yZyIsImF1ZCI6ImV4YW1wbGUuY29tIiwiaWF0IjoxNzI1OTYyNjY4LCJleHAiOjE3MjU5NjYyNjgsInVzZXJuYW1lIjoiYWRtaW4ifQ" | base64 --decode
```

- Decoded Payload

```json
{
  "iss": "example.org",
  "aud": "example.com",
  "iat": 1725962668,
  "exp": 1725966268,
  "username": "admin"
}
```

> Important: JWT payloads are encoded, not encrypted. Anyone with the token can read the payload.


### 3. Signature

- The signature ensures:

  - Token integrity

  - Token authenticity

#### Signature Creation

```text
HMACSHA256(
  base64UrlEncode(header) + "." + base64UrlEncode(payload),
  secret
)
```

- Prevents tampering

- Proves token was issued by a trusted party

> The signature is cryptographic data and cannot be meaningfully decoded like header or payload.


## JWT Signature Verification

- When a server receives a JWT:

1. It extracts the header and payload

2. Recomputes the signature using the expected key

3. Compares it with the received signature

4. If they match → token is valid

> If verification fails → token is rejected


## JWT Signing Algorithms

### HMAC (HS*)

- Symmetric key

- Same secret used to sign and verify

- Common algorithm: `HS256`

- Risk: secret disclosure allows full token forgery


### RSA (RS*)

- Asymmetric cryptography

- Private key → signing

- Public key → verification

- Common algorithm: `RS256`

- Preferred for distributed systems


### ECDSA (ES*)

- Elliptic Curve Cryptography

- Smaller keys, strong security

- Common algorithm: `ES256`

### RSASSA-PSS (PS*)

- RSA variant with probabilistic padding

- More resistant to cryptographic attacks

- Example: `PS256`

### `none` Algorithm

- No signature verification

- Extremely insecure

- Must never be enabled

## Choosing the Right Algorithm

- Use HS256 only when secrets are securely managed

- Prefer RS256 or ES256 for production systems

- Never accept `alg: none`

- Enforce strict algorithm whitelisting


## JWT Security Considerations

- JWT ≠ encrypted token

- Do not store sensitive data in payload
- Always validate:

  - Signature
  
  - Expiration (`exp`)
  - Issuer (`iss`)
  
  - Audience (`aud`)

- Rotate signing keys regularly

- Use short expiration times


## JWT Editor (Burp Suite)

- JWT Editor is a Burp Suite extension used for JWT testing:

  - Decode / modify JWTs

  - Sign and re-sign tokens

  - Encrypt / decrypt JWTs

  - Test JWT-based authentication flaws

Extension: [https://portswigger.net/bappstore/26aaa5ded2f74beea19e2ed8345a93dd](https://portswigger.net/bappstore/26aaa5ded2f74beea19e2ed8345a93dd)


## Attacking JWT – Weak Secret (HS256)

- If a weak secret is used, attackers can brute-force it.

### Brute-force JWT Secret

```bash
hashcat -m 16500 -a 0 jwt.txt /opt/jwt.secrets.list
```

### Impact

- Modify claims (e.g. `role=admin`)

- Re-sign valid tokens

- Authentication bypass

## Key Takeaways

- JWTs are signed, not encrypted by default

- Weak secrets break JWT security

- Algorithm confusion is dangerous

- JWTs must be treated as untrusted input

## References

- [RFC 7519 — JSON Web Token (JWT)](https://www.rfc-editor.org/rfc/rfc7519)
- [RFC 7515 — JSON Web Signature (JWS)](https://www.rfc-editor.org/rfc/rfc7515)
- [RFC 7517 — JSON Web Key (JWK)](https://www.rfc-editor.org/rfc/rfc7517)
- [RFC 7518 — JSON Web Algorithms (JWA)](https://www.rfc-editor.org/rfc/rfc7518)
- [RFC 8725 — JSON Web Token Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725)
- [PortSwigger Web Security Academy — JWT attacks](https://portswigger.net/web-security/jwt)
- [OWASP Cheat Sheet — JSON Web Token for Java](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)
- [RFC 6750 — OAuth 2.0 Bearer Token Usage](https://www.rfc-editor.org/rfc/rfc6750)
- [CWE-347 — Improper Verification of Cryptographic Signature](https://cwe.mitre.org/data/definitions/347.html)
- [OWASP Top 10:2021 — A02 Cryptographic Failures](https://owasp.org/Top10/A02_2021-Cryptographic_Failures/)

---

## Related
- [[Authentication-Testing]] — JWTs are tested as the primary stateless authentication scheme under OWASP Section 4.4
- [[Session-Management/Session-Management|Session Management]] — JWT frequently replaces traditional cookie-based sessions; understanding both is required
- [[Cookies-vs-Sessions-vs-Authentication-Tokens-(JWT)]] — sibling note comparing the three mechanisms side-by-side
- [[jwt_tool]] — sibling note on the primary CLI tool for inspecting and exploiting JWT weaknesses
- [[Web-Application-Penetration-Test]] — parent MOC
- [[OAuth-SAML-and-SSO-Attacks]] — OIDC id_token is a JWT; OAuth/SAML attack context
- JWT in API Context — the API course's treatment: bearer-token transport, resource-server validation, and refresh-token lifecycle.
