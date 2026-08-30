# JWT Authentication Bypass via kid Header Path Traversal

This PortSwigger lab exploits a server that uses the JWT `kid` header as a file path to load its signing key, letting an attacker point `kid` at a predictable file and sign a forged token with its known contents.

> [!warning] Authorized use only
> This walkthrough is for the PortSwigger Web Security Academy lab and other
> systems you are authorized to test. Forging tokens against applications you do
> not own is illegal.

Lab: <https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-kid-header-path-traversal>

- **Vulnerability type:** trusting the attacker-controlled `kid` header as a filesystem path to the verification key.
- **Impact:** attacker signs their own token with a predictable key → admin access.

---

## Root Cause

The `kid` (key ID) header is meant to tell the server *which* key from its trusted key store to use for verification. This server instead treats `kid` as a **file path** and reads the key from disk. Because the value is attacker-controlled and used without sanitisation:

- The attacker sets `kid` to a **path traversal** sequence pointing at a file whose contents they can predict.
- `/dev/null` is the ideal target: it always exists and always reads as **empty**, so the effective HMAC key is an empty/null value the attacker also knows.
- Knowing the key, the attacker signs a token with `sub: administrator` that the server verifies as valid.

```text
kid = ../../../../../../dev/null   →  server reads an empty file as the key
                                   →  attacker signs with the same empty key
                                   →  signature validates  →  claims trusted
```

This is a **key-source flaw**, not a broken cipher — HS256 works exactly as designed on a key the attacker controls.

---

## Exploitation

### 1. Confirm the admin restriction

1. Log in to your own account and send the post-login `GET /my-account` request to Burp Repeater.
2. Change the path to `/admin` and send it. The admin panel is only reachable as the `administrator` user.

```http
GET /admin HTTP/1.1
Host: TARGET
Cookie: session=<your-JWT>
```

### 2. Generate a suitable signing key

1. Go to the **JWT Editor Keys** tab in Burp's main tab bar.
2. Click **New Symmetric Key**.
3. In the dialog, click **Generate** to create a new key in JWK format (key size is adjusted automatically).
4. Replace the generated `k` value with a Base64-encoded null byte: `AA==`.

> [!note]
> `AA==` is a workaround: the JWT Editor extension will not sign with a truly
> empty string, so a single null byte stands in for the empty contents of
> `/dev/null`.

### 3. Modify and sign the JWT

1. Go back to the `GET /admin` request in Repeater and switch to the **JSON Web Token** message-editor tab.
2. In the JWT header, set `kid` to a path-traversal sequence pointing at `/dev/null`:

```json
{
  "kid": "../../../../../../../dev/null",
  "alg": "HS256"
}
```

3. In the payload, change the `sub` claim to `administrator`:

```json
{
  "sub": "administrator"
}
```

4. At the bottom of the tab, click **Sign**, then select the symmetric key generated above.
5. Ensure **Don't modify header** is selected, then click **OK**. The token is now signed using the null byte as the secret.

### 4. Access the admin panel and solve

Send the request — the admin panel now loads. Then invoke the delete endpoint to finish the lab:

```http
GET /admin/delete?username=carlos HTTP/1.1
Host: TARGET
```

---

## Why This Works

| Step | What the server does |
|---|---|
| Reads `kid` from the token header | Trusts it as a filesystem path |
| No path sanitisation | `../` traversal escapes the key directory |
| Loads key from `/dev/null` | Reads an empty file — a key the attacker also knows |
| Verifies HS256 signature | Passes, because both sides used the same empty key |

The server never restricts `kid` to a known key store, so the attacker supplies both the key *and* the signature.

---

## Comparison with Other JWT Attacks

| Attack Type | Root Cause |
|---|---|
| `alg:none` | Signature verification disabled |
| Weak HS256 | Guessable shared secret |
| JWK / jku injection | Attacker supplies the verification key |
| **kid path traversal** | Attacker steers key loading to a predictable file |

---

## Remediation

1. Treat `kid` as an **opaque identifier** into a trusted key store — never as a file path.
2. If key material is loaded by ID, look it up in an allow-list; reject unknown IDs.
3. Reject path-traversal characters (`../`, null bytes) in header values on principle.
4. Pin the expected algorithm server-side and ignore attacker-supplied `alg`/`kid` semantics beyond key selection.

---

## Detection & Blue-Team

Log rejected tokens with their `kid` value; path-traversal sequences (`../`, `/dev/null`, absolute paths) in `kid` are a clear attack signature. Alert on JWTs whose `kid` resolves outside the expected key directory, and on successful verifications keyed to empty/short secrets.

---

## References

- PortSwigger – JWT authentication bypass via kid header path traversal: <https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-kid-header-path-traversal>
- PortSwigger – JWT attacks: <https://portswigger.net/web-security/jwt>
- RFC 7515 §4.1.4 – the `kid` header parameter: <https://www.rfc-editor.org/rfc/rfc7515#section-4.1.4>

---

## Related

- [[JWT-Authentication-Bypass-via-JWK-Header-Injection]] — sibling header-injection variant.
- [[JWT-Authentication-Bypass-via-jku-Header-Injection]] — sibling header-injection variant.
- [[JSON-Web-Tokens(JWT)]] — JWT fundamentals.
- [[jwt_tool]] — tooling to forge and test JWTs.
- [[Authentication-Testing]] — broader auth-bypass testing.
