# JWT Authentication Bypass via Unverified Signature

https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-unverified-signature

## Root Cause (what’s broken)

- The server does not verify the JWT signature at all.

- That means:

  - You can modify the payload

  - Leave the signature untouched

  - Server will still trust the token

## Where you are so far (recap)

- Found JWT in `/my-account`

- Decoded payload

- Changed `sub` from `wiener` → `administrator`

- Confirmed `/admin` is admin-only


## Critical Step (the actual bypass)

### Do NOT re-sign the token

- This is the key point.

> After changing:

```json
{
  "sub": "administrator"
}
```

> Leave the signature exactly as it is

- Do not:
  - Generate a new signature

  - Change the secret

  - Change `alg`

- Just click Apply changes in Burp Inspector

Why?

> Because the server never checks whether the signature matches the payload.


### Send the modified request

- In Burp Repeater:

  - Path: `/admin`

  - Cookie: modified JWT (payload edited, signature unchanged)

  - Send the request

> You should now see the admin panel


### Delete Carlos (or the required user)

- Once inside `/admin`:

- Click Delete carlos

- Lab solved 


## Why This Works (interview / report ready explanation)

- Vulnerability:

  - JWT authentication bypass due to missing signature verification

- Impact:

  - Any user can escalate privileges

  - Full account takeover (including admin)

- Attack Technique:

  - Modify JWT claims (`sub`, `role`, etc.)

  - Reuse original signature

  - Server blindly trusts token contents

- Fix:

  - Always verify JWT signatures

  - Reject tokens with:

  - Invalid signatures
  
  - Tampered payloads

- Use trusted JWT libraries correctly

## Pro Tip (Burp workflow)

> For these labs:

- Inspector → JWT → Payload

- Edit claim

- Apply changes

- Never touch the signature unless the lab explicitly says `alg:none` or key confusion

## Related
- [[JWT-Authentication-Bypass-via-Flawed-Signature-Verification]] — sibling signature-bypass variant
- [[JWT-Authentication-Bypass-via-Weak-Signing-Key]] — bypass via a brute-forceable key
- [[JSON-Web-Tokens(JWT)]] — JWT fundamentals
- [[jwt_tool]] — tooling to test these bypasses
- [[Authentication-Testing]] — broader auth-bypass testing
