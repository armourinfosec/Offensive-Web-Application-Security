# JWT Authentication Bypass via `jku` Header Injection

Lab: PortSwigger Web Security Academy
Vulnerability: Trusting attacker-controlled JWK Set URL (`jku`)
Impact: Forge valid JWT → gain admin access

 [https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-jku-header-injection](https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-jku-header-injection)


##  Root Cause

The application:

* Trusts the `jku` header in JWTs
* Fetches the public key from the attacker-supplied URL
* Uses that key to verify the token signature

 An attacker can host their own JWK Set, sign arbitrary tokens, and the server will accept them as valid.


## Part 1 – Upload a Malicious JWK Set

### 1⃣ Setup JWT Editor

* Open Burp Suite
* Install JWT Editor from the BApp Store


### 2⃣ Capture a Valid JWT

1. Log in with your own user
2. Send the authenticated request to Burp Repeater:

   ```http
   GET /my-account
   ```
3. Change the path to:

   ```http
   GET /admin
   ```
4. Confirm access is denied (admin-only)


### 3⃣ Generate an RSA Key Pair

1. Go to JWT Editor → Keys
2. Click New RSA Key
3. Click Generate
4. Click OK to save the key

> Key size will be auto-adjusted later — no need to change it.


### 4⃣ Host a Malicious JWK Set

1. Open the Exploit Server
2. Replace the Body with an empty JWK Set:

   ```json
   {
       "keys": []
   }
   ```


### 5⃣ Add Your Public Key to the JWK Set

1. In JWT Editor → Keys
2. Right-click your generated RSA key
3. Select Copy Public Key as JWK
4. Paste it into the `keys` array
5. Store the exploit

 Final JWK Set example:

```json
{
    "keys": [
        {
            "kty": "RSA",
            "e": "AQAB",
            "kid": "893d8f0b-061f-42c2-a4aa-5056e12b8ae7",
            "n": "yy1wpYmffgXBxhAUJzHHocCuJolwDqql75ZWuCQ_cb33K2vh9mk6GPM9gNN4Y_qTVX67WhsN3JvaFYw"
        }
    ]
}
```

 Important: Note the `kid` value — you’ll need it next.


## Part 2 – Modify and Sign the JWT

### 6⃣ Edit the JWT Header

1. Return to the GET /admin request in Repeater
2. Open the JSON Web Token tab

#### Modify the JWT header:

* Replace the existing `kid` with your JWK’s `kid`
* Add a `jku` parameter pointing to your exploit server

Example:

```json
{
  "alg": "RS256",
  "kid": "893d8f0b-061f-42c2-a4aa-5056e12b8ae7",
  "jku": "https://YOUR-EXPLOIT-SERVER/exploit"
}
```


### 7⃣ Modify the JWT Payload

Change the `sub` claim:

```json
{
  "sub": "administrator"
}
```


### 8⃣ Sign the Token

1. Click Sign
2. Select your generated RSA key
3. Ensure “Don’t modify header” is checked
4. Click OK

 The JWT is now:

* Signed with your private key
* Verified by the server using your hosted public key


### 9⃣ Access Admin Panel

* Send the modified request
* You should now have admin access


## Part 3 – Complete the Lab

1. In the admin response, find:

   ```text
   /admin/delete?username=carlos
   ```
2. Send the request
3.  Lab solved


##  Key Takeaways

* `jku` should never be trusted from user input
* Servers must:

  * Whitelist allowed JWK URLs
  * Or ignore `jku` entirely
* JWT signature ≠ trust if key source is attacker-controlled

## Related
- [[JWT-Authentication-Bypass-via-JWK-Header-Injection]] — sibling header-injection variant
- [[JWT-Authentication-Bypass-via-kid-Header-Path-Traversal]] — another header-based bypass
- [[JSON-Web-Tokens(JWT)]] — JWT fundamentals
- [[jwt_tool]] — tooling to forge/test JWTs
- [[Authentication-Testing]] — broader auth-bypass testing
