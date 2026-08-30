# OAuth SAML and SSO Attacks

Single sign-on hands identity from one party to another across a browser redirect, and this hub is the map of that trust boundary: the shared primer, the note index, and the detection and remediation context that every sibling note in this folder inherits.

> [!warning] Authorized use only
> Every technique indexed here manipulates live authentication material — authorization codes, `id_token`s, SAML assertions — belonging to real accounts. Federated flows also drag **third-party identity providers** into the blast radius: an authorization server, a social login platform, or a corporate IdP is usually **outside** the scope you were granted for the relying party. Get written authorization naming every party in the chain before testing, and never redeem a code or assertion you were not authorized to redeem.

---

## Overview

Single sign-on splits authentication across two parties. An **Identity Provider (IdP)** knows who the user is; a **Service Provider (SP)** — called a **Relying Party (RP)** or **Client** in the OAuth/OIDC vocabulary — trusts what the IdP says about them. The user authenticates once and gains access to many applications without re-entering credentials.

Three protocols dominate:

| Protocol | What it actually is | Spec | Token format |
|---|---|---|---|
| **OAuth 2.0** | An **authorization** delegation framework. It grants a client scoped access to a resource. It says nothing about identity. | RFC 6749 | Opaque or JWT `access_token` |
| **OpenID Connect (OIDC)** | A thin **identity** layer on top of OAuth 2.0, adding a signed `id_token` and a userinfo endpoint. | OpenID Connect Core 1.0 (OpenID Foundation) | `id_token` — a JWT |
| **SAML 2.0** | The older XML-based federation standard, still ubiquitous in enterprise SSO. **An OASIS Standard, not an RFC.** | OASIS SAML V2.0 (15 March 2005) | `<saml:Assertion>` — signed XML |

Different eras and different encodings, but the same three recurring failures across all of them: **loose endpoint and redirect validation**, **missing CSRF binding between the request and the response**, and **broken signature verification over the token or assertion**.

The current security baseline for OAuth is **RFC 9700, "Best Current Practice for OAuth 2.0 Security" (BCP 240, January 2025)**. It supersedes much of the original RFC 6749 security guidance — attribute deprecations to RFC 9700, not to RFC 6749, which never deprecated anything.

---

## Course boundary — read this before using the folder

This topic is split deliberately across two courses in the vault, and the split is by **where exploitation happens**, not by protocol.

> [!important] Flow mechanics live in the API course. Browser exploitation lives here.
> **Do not look for grant-type reference material in this folder.** The full request/response sequence for every grant type, the PKCE derivation, the token endpoint contract, discovery documents and JWKS retrieval are written out in
> OAuth 2.0 Flows and
> OpenID Connect.
> The **authorization-server side** of OAuth abuse — client registration, scope enforcement, token introspection, refresh-token handling — is in
> OAuth 2.0 Attacks and
> Token Lifecycle and Refresh Abuse.

What belongs **here**, in the web course, is anything whose exploitation needs a **browser, a victim session, and a navigation**: an attacker-hosted page, a `Referer` header, a URL fragment, an auto-submitting form, a cross-origin redirect chain, or a cookie that rides along with a request the victim did not intend to make.

**SAML belongs entirely to this course.** It is XML-and-browser SSO delivered by auto-submitting HTML forms; it has no API analogue and no counterpart note in the API course.

Two topics genuinely sit in both courses, and the notes here are explicit about it rather than silently duplicating:

| Topic | This course covers | The API course covers |
|---|---|---|
| `redirect_uri` validation | The **browser exploitation path** — building the malicious authorization URL, chaining an open redirect on the registered client, catching the code on attacker infrastructure | The **authorization-server side** — matching rules, client registration, per-client allow-lists |
| `state` / CSRF binding | **Delivering the CSRF** — the attacker page, the auto-submit form, the victim's session cookie | Server-side issuance, storage and verification of `state` |

---

## Primer

### OAuth 2.0 roles, at a glance

| Role (RFC 6749 §1.1) | Description | Example |
|---|---|---|
| **Resource Owner** | The user who owns the data and grants access. | A Google account holder |
| **Client** | The application requesting access — the "Login with X" site. | `client.com` |
| **Authorization Server** | Authenticates the resource owner and issues tokens. | `accounts.google.com` |
| **Resource Server** | Hosts the protected API and validates the access token. | `www.googleapis.com` |

### Grant types, at a glance

This is a **naming reference only** — the full sequences are in OAuth 2.0 Flows.

| Grant | Status per RFC 9700 | Why a browser tester cares |
|---|---|---|
| **Authorization Code** | The default. `code` returned to `redirect_uri`, exchanged server-side for tokens. | The `code` travels through the browser as a **query parameter** — it can leak via `Referer`, history, logs, and redirect chains. |
| **Authorization Code + PKCE** (RFC 7636) | **Required** for public clients: "Public clients MUST use PKCE" (RFC 9700 §2.1.1); authorization servers MUST support it. | A stolen code is useless *only if* the server actually enforces `code_verifier` — see the PKCE downgrade attack (RFC 9700 §4.8). |
| **Implicit** (`response_type=token`) | Deprecated. Clients "SHOULD NOT use the implicit grant … or other response types issuing access tokens in the authorization response" (RFC 9700 §2.1.2). | Tokens land in the **URL fragment**, readable by any JavaScript on the callback page and retained in history. |
| **Hybrid** (`code id_token`, `code token`) | Discouraged where it returns tokens in the authorization response. | Lets an attacker splice a token from one flow into another when `nonce`/`state` binding is weak. |
| **Resource Owner Password Credentials** | "MUST NOT be used" (RFC 9700 §2.4). | Not browser-delivered — a finding by its mere presence. |
| **Client Credentials** | Machine-to-machine, no user context. | No browser, no victim — out of scope for this folder. |

The parameters a browser tester manipulates on the authorization request:

```http
GET /authorize?response_type=code
   &client_id=abc123
   &redirect_uri=https://client.com/callback
   &scope=openid%20profile%20email
   &state=RANDOM_CSRF_BINDING
   &nonce=RANDOM_ID_TOKEN_BINDING
   &code_challenge=BASE64URL_SHA256_OF_VERIFIER
   &code_challenge_method=S256 HTTP/1.1
Host: auth.victim.com
```

- `redirect_uri` — where the response lands. See [[OAuth-Redirect-URI-Attacks]].
- `state` — binds the response to the browser session that started the request. See [[OAuth-State-CSRF-and-Account-Linking]].
- `nonce` — binds the `id_token` to this specific authorization request. See [[OIDC-ID-Token-Attacks]].
- `code_challenge` / `code_challenge_method` — PKCE. Stripping these is [[OAuth-Token-Leakage|a downgrade test]].

### SAML: SP-initiated vs IdP-initiated

Both bindings matter, because the attacker-relevant difference is whether the SP has anything to correlate the response against.

```text
SP-initiated (SAML 2.0 Web Browser SSO Profile)
 Browser                     Service Provider (SP)              Identity Provider (IdP)
    |--- GET /app ------------------>|                                   |
    |<--- 302 to IdP: SAMLRequest (AuthnRequest, ID=_req123) + RelayState |
    |--- GET IdP/sso?SAMLRequest=..&RelayState=.. ------------------------------->|
    |--- authenticate (credentials / MFA) --------------------------------------->|
    |<--- auto-submit HTML form: POST SP/acs  SAMLResponse=<base64 XML> + RelayState
    |--- POST /acs  SAMLResponse, RelayState ---->|                              |
    |     (assertion carries InResponseTo="_req123" — the SP CAN correlate)      |
    |<--- Set-Cookie: session ---------------------|                             |
```

```text
IdP-initiated (no AuthnRequest exists)
 Browser                     Identity Provider (IdP)             Service Provider (SP)
    |--- login at IdP portal / click app tile -->|                              |
    |<--- auto-submit form: POST SP/acs  SAMLResponse=<base64 XML> -------------|
    |--- POST /acs SAMLResponse ------------------------------------->|
    |     (NO InResponseTo — the SP has nothing to correlate against)  |
    |<--- Set-Cookie: session ----------------------------------------|
```

IdP-initiated flows carry structurally higher risk: with no `AuthnRequest` there is no `InResponseTo` to check, so the SP's only defences against replay are `Recipient`, `AudienceRestriction`, the validity window, and an assertion-ID replay cache. Weaken any of those and a captured `SAMLResponse` becomes portable. See [[SAML-Replay-and-RelayState-Abuse]].

The delivery mechanism is worth stating plainly, because it is what makes SAML a *browser* attack surface: the IdP returns an **HTML page containing a form that JavaScript auto-submits** to the SP's Assertion Consumer Service (ACS) endpoint. The assertion is a form field in a cross-site POST that the victim's browser makes on the attacker's behalf.

```html
<!-- What the IdP actually returns (HTTP-POST binding, saml-bindings-2.0-os §3.5) -->
<html>
  <body onload="document.forms[0].submit()">
    <form method="post" action="https://sp.corp.com/saml/acs">
      <input type="hidden" name="SAMLResponse" value="PHNhbWxwOlJlc3BvbnNlIC4uLg==">
      <input type="hidden" name="RelayState" value="/dashboard">
      <noscript><input type="submit" value="Continue"></noscript>
    </form>
  </body>
</html>
```

### Decoding the two SAML bindings

Every SAML note in this folder assumes you can round-trip a message. Prove that first.

```bash
# HTTP-POST binding: plain Base64 (form field is URL-encoded on the wire)
echo "$SAMLRESPONSE" | base64 -d | xmllint --format -

# HTTP-Redirect binding: raw DEFLATE (no zlib/gzip header) THEN Base64 THEN URL-encoding
python3 -c "
import base64, sys, zlib, urllib.parse
raw = urllib.parse.unquote(sys.argv[1])
print(zlib.decompressobj(-15).decompress(base64.b64decode(raw)).decode())
" "$SAMLREQUEST" | xmllint --format -

# Re-encode a modified message for the HTTP-Redirect binding
python3 -c "
import base64, zlib, urllib.parse
data = open('modified.xml','rb').read()
c = zlib.compressobj(9, zlib.DEFLATED, -15)
print(urllib.parse.quote(base64.b64encode(c.compress(data) + c.flush()).decode()))
"
```

> [!tip] Always establish a positive control
> Re-encode the **unmodified** message and replay it. If that is rejected, every subsequent "attack failed" result is meaningless — you have an encoding bug, not a hardened SP.

---

## Notes in this sub-module

| Note | What it covers |
|---|---|
| [[OAuth-Redirect-URI-Attacks]] | Browser-side `redirect_uri` validation bypass — substring, prefix, path-append and subdomain variants; chaining an open redirect on the *registered* URI so the check passes and the code still lands with the attacker; catching and exchanging the code. RFC 9700 §4.1 and §4.11. |
| [[OAuth-State-CSRF-and-Account-Linking]] | The full browser CSRF path: attacker-hosted auto-submit page against the OAuth callback, forced login, and account-linking takeover where the client merges an unverified IdP email onto an existing local account. RFC 9700 §4.7. |
| [[OAuth-Token-Leakage]] | How codes and tokens escape the browser — `Referer` leakage to third-party assets, URL fragments read by JavaScript, browser history and proxy logs, `prompt=none` iframe silent re-auth, and PKCE downgrade making a leaked code redeemable. RFC 9700 §4.2, §4.3, §4.8. |
| [[OIDC-ID-Token-Attacks]] | The `id_token` as a browser-delivered credential — `nonce` binding and replay, unverified `iss`/`aud` enabling cross-tenant replay against a different relying party, and the client-side JWT verification failures that follow it. |
| [[SAML-Signature-Wrapping]] | XML Signature Wrapping (XSW) — the signature validator and the application logic resolving different nodes; the documented XSW variants and how to generate and triage them. |
| [[SAML-Signature-Exclusion-and-Comment-Injection]] | Stripping `<ds:Signature>` outright, signing the wrong element, unsigned-assertion acceptance, and the canonicalization comment-injection class that lets `<!---->` split a `NameID` between the digest and the parsed value. |
| [[SAML-Replay-and-RelayState-Abuse]] | Replaying a captured `SAMLResponse` across SPs and sessions when `Recipient`, `AudienceRestriction`, `InResponseTo` or the validity window are weak; `RelayState` as an open-redirect phishing primitive mid-SSO. |
| [[SSO-Testing-Tooling]] | Burp workflow for long redirect chains, SAML Raider, EsPReSSO, `jwt_tool`, match-and-replace recipes, and the decode/re-encode scripts for both bindings. |

---

## Quick reference — the attack surface at a glance

| Attack | Protocol | Root cause | Where it is developed |
|---|---|---|---|
| `redirect_uri` substring/prefix bypass | OAuth | Loose matching instead of exact string equality | [[OAuth-Redirect-URI-Attacks]] |
| Open redirect on registered `redirect_uri` | OAuth | Registered URI itself forwards to attacker | [[OAuth-Redirect-URI-Attacks]] |
| Code theft via `Referer` | OAuth | Callback page loads third-party assets while `code` is still in the URL | [[OAuth-Token-Leakage]] |
| Implicit-flow fragment leakage | OAuth | Token returned in URL fragment, readable by page JavaScript | [[OAuth-Token-Leakage]] |
| PKCE downgrade | OAuth | `code_verifier` not enforced, or `plain` accepted | [[OAuth-Token-Leakage]] |
| Missing / unverified `state` | OAuth | No binding between authorization request and browser session | [[OAuth-State-CSRF-and-Account-Linking]] |
| Account-linking takeover | OAuth | Client auto-merges an unverified IdP-asserted email | [[OAuth-State-CSRF-and-Account-Linking]] |
| Missing / reused `nonce` | OIDC | `id_token` not bound to the originating request | [[OIDC-ID-Token-Attacks]] |
| Unverified `iss` / `aud` | OIDC | Client accepts a token minted for another tenant or client | [[OIDC-ID-Token-Attacks]] |
| XML Signature Wrapping | SAML | Signature validated on one node, identity read from another | [[SAML-Signature-Wrapping]] |
| Signature exclusion | SAML | Signature presence not tied to the trusted element | [[SAML-Signature-Exclusion-and-Comment-Injection]] |
| Comment / canonicalization injection | SAML | Comment nodes stripped between digest and parsed value | [[SAML-Signature-Exclusion-and-Comment-Injection]] |
| XXE in the assertion consumer | SAML | DTDs and external entities enabled in the XML parser | [[SAML-Signature-Wrapping]], [[XML-eXternal-entity(XXE)-Injection]] |
| Cross-SP assertion replay | SAML | Weak `Recipient` / `AudienceRestriction` / `InResponseTo` | [[SAML-Replay-and-RelayState-Abuse]] |
| `RelayState` open redirect | SAML | Raw client-supplied URL used as post-login destination | [[SAML-Replay-and-RelayState-Abuse]] |

---

## Testing workflow

The order matters — SSO bugs live in the seams between parties, and you cannot see the seams until the whole chain is mapped.

1. **Capture the whole flow, unmodified.** Every hop, every host, every parameter, from the first `GET /login` to the final `Set-Cookie`. Use Burp's target sitemap and keep the raw log; you will refer back to it constantly. See [[SSO-Testing-Tooling]].
2. **Classify the protocol and grant.** `SAMLRequest`/`SAMLResponse` form fields mean SAML. `response_type=code` with `code_challenge` means auth code + PKCE. `#access_token=` in a fragment means implicit or hybrid. Fetch `/.well-known/openid-configuration` if OIDC is in play.
3. **Identify the trust boundary.** Which host is the IdP, which is the SP, which is in your engagement scope. Stop and confirm authorization before touching anything on the IdP side.
4. **Attack the binding parameters first** — `state`, `nonce`, `InResponseTo`. These are cheap to test, high impact, and do not require any forgery.
5. **Attack the destination** — `redirect_uri`, `RelayState`. Both control where a credential lands.
6. **Attack the credential itself** — assertion signature handling, `id_token` claims. Most expensive, most detectable, so do it last.
7. **Check what leaks after success.** A valid login is not the end of the test: look at what is still in the URL, what third-party assets the landing page loads, and what ends up in browser history.

---

## Impact

| Outcome | Typical severity | How it is reached |
|---|---|---|
| Full account takeover of an arbitrary user | Critical | Code/token theft via `redirect_uri` bypass or leakage; forged or wrapped SAML assertion naming another subject |
| Privilege escalation to administrator | Critical | Assertion or `id_token` forged with an elevated role/group claim |
| Silent account linking → persistent attacker access | High | Missing `state` on the linking callback, or unverified-email auto-merge |
| Cross-application lateral movement | High | Assertion replayed from one SP to another SP that trusts the same IdP |
| Credential-grade token disclosure | High | Fragment tokens read by third-party JavaScript on the callback page |
| Convincing phishing with a legitimate IdP in the address bar | Medium | `RelayState` or `redirect_uri` open redirect mid-SSO |
| Server file read / SSRF from the SP | High | XXE in the assertion consumer |
| Information disclosure (email, group membership, tenant) | Low–Medium | Over-broad scopes or over-shared assertion attributes |

Severity in a real report depends on what the SP protects and whether the flow is reachable pre-authentication. An assertion forgery against an internal HR portal and the same bug against the SSO front door for a cloud tenant are not the same finding.

---

## Detection

Shared defender-side guidance for every attack in this folder. Per-attack signatures live in the individual notes.

**On the authorization server / IdP**

- Alert on authorization requests whose `redirect_uri` does not exactly match a registered value for that `client_id` — including near-misses, which are the fingerprint of a bypass hunt rather than a broken client.
- Alert on authorization requests with **no `state`**, or callbacks whose `state` matches no recently issued value.
- Alert on `code_challenge` disappearing from a client that normally sends it, or `code_challenge_method` changing from `S256` to `plain`.
- Alert on tokens issued to `client_id`s that are not in your registered-application inventory — rogue client registration is a precondition for several of these attacks.
- Alert on authorization codes **redeemed more than once**. Codes are single-use by definition; a second redemption is either a bug or an attack.

**On the service provider / relying party**

- Log **every** signature-validation failure, SAML and JWT alike, with the raw message retained. A spike is the loudest signal in this entire class — XSW variant sweeps and `alg` fuzzing generate dozens of failures in seconds.
- Alert on SAML responses containing **more than one `<Assertion>` element**, or assertions with **duplicate or reused `ID` attributes**. Both are wrapping fingerprints and neither has a legitimate cause in a normal flow.
- Alert on assertions arriving with **no `InResponseTo`** at an SP configured for SP-initiated flow only.
- Alert on the **same assertion `ID` presented twice** — this is exactly what an assertion replay cache is for, and the cache miss should be an alert, not just a rejection.
- Alert on `RelayState` values that are absolute URLs or contain an external host, rather than the internal paths your application actually emits.
- Watch for successful logins whose `NameID` or `sub` was never provisioned in your directory — a forged assertion often names a plausible-looking account that does not exist.
- Monitor for the same account authenticating from two distinct IdP identities within a short window, which is the tail of a successful account-linking attack.

**On the browser side, in your own telemetry**

- Referrer-leaked codes are visible in the logs of whatever third party received them; if you run the analytics endpoint, look for `code=` and `SAMLResponse=` in `Referer` values.

---

## Remediation

Shared guidance. Each sibling note carries the specific fix for its own attack; this is the list that goes in the report's summary section.

**OAuth / OIDC**

- **Exact string matching of `redirect_uri`** against a per-client, pre-registered allow-list. RFC 9700 §2.1: authorization servers "MUST utilize exact string matching except for port numbers in localhost redirection URIs of native apps". No prefix, suffix, wildcard or regex matching, ever.
- **Eliminate open redirects on registered `redirect_uri` hosts.** An exact-match check is worthless if the matched URI itself forwards the code onward. See [[Unvalidated-Redirects-and-Forwards]].
- **Mandatory PKCE.** RFC 9700 §2.1.1: "Public clients MUST use PKCE"; authorization servers "MUST support PKCE". Reject `code_challenge_method=plain`; require `S256`. Reject token requests with no `code_verifier` when a challenge was issued.
- **Mandatory, verified `state`** — cryptographically random, single-use, bound to the browser session, and **compared** on the callback rather than merely echoed.
- **Mandatory, verified `nonce`** on every `id_token`, rejecting reuse.
- **Do not issue tokens in the authorization response.** RFC 9700 §2.1.2 deprecates the implicit grant and hybrid response types that return access tokens; use the authorization code grant with PKCE.
- **Verify `iss`, `aud` and `exp`** on every `id_token`, with the JWKS **pinned** to the pre-registered discovery endpoint. Never fetch verification keys from a URL supplied inside the token (`jku`, `x5u`) — see [[JSON-Web-Tokens(JWT)]].
- **Single-use authorization codes with short TTLs**, invalidated on first redemption and on any redemption failure.
- **`Referrer-Policy: no-referrer`** on the callback route, and strip credential-bearing parameters from the URL (via `history.replaceState` or a server-side redirect) before rendering any third-party content.
- **Verify email ownership independently** before linking a social identity to an existing local account. Never trust an IdP-asserted `email` claim as proof of control unless `email_verified` is present *and* that IdP is one you trust to enforce it.

> [!warning] This list is a baseline, not a guarantee — two documented bypasses clear all of it
> Cookie tossing (CVE-2024-21583) forges the *session identity* the callback trusts, not the flow itself: `state` validates, PKCE validates, and the victim's own browser completes a fully legitimate exchange under an attacker-planted identifier — `state`/PKCE have nothing to check because no cross-site forgery occurred. See [[Session-Management/Session-Fixation#case-study-cookie-tossing-hijacks-an-oauth-account-linking-flow-elliot-ward-snyk-2024|Session Fixation]]. Separately, exact-string `redirect_uri` matching at `/authorize` can be bypassed downstream of the matcher via mass assignment into session-carried authorization state (CVE-2021-27582) — see [[OAuth-Redirect-URI-Attacks#pattern-7-redirect_uri-session-poisoning-michael-stepankin-2021|OAuth Redirect URI Attacks — Pattern 7]]. Report the remediation list above, but do not represent it as closing every path to account takeover.

**SAML**

- **Validate the signature over the exact element the application consumes.** Resolve the assertion by its **signed `ID`**, not by document position or an XPath like "the first `<Assertion>`". This single rule kills the entire XSW class.
- **Reject responses containing more than one `<Assertion>`** unless your deployment genuinely requires them.
- **Use a maintained SAML library. Do not hand-roll XML-DSig validation.** Keep it patched — the wrapping and canonicalization bug classes recur across implementations.
- **Disable DTDs and external entities** in every XML parser that touches a SAML message (`XMLConstants.FEATURE_SECURE_PROCESSING` in Java, `defusedxml` in Python, and equivalent hardening elsewhere). See [[XML-eXternal-entity(XXE)-Injection]].
- **Validate `Recipient`, `AudienceRestriction`, `InResponseTo`, `NotBefore` and `NotOnOrAfter`** on every assertion, and keep a **replay cache of assertion `ID`s** for at least the assertion validity window.
- **Disable IdP-initiated SSO** at SPs that only need SP-initiated flow. If it must stay enabled, the audience and recipient checks become the only replay defence and must be strict.
- **Treat `RelayState` as an opaque, server-side-resolved token**, not a URL. If it must carry a destination, allow-list internal paths only.
- **Sign and encrypt assertions** (`<xenc:EncryptedAssertion>`) where the channel is not trusted end to end; encryption defeats most tampering outright.
- **Pin the IdP signing certificate** and validate it against the configured metadata — do not trust a certificate embedded in the response itself.

---

## References

- [RFC 6749 — The OAuth 2.0 Authorization Framework](https://www.rfc-editor.org/rfc/rfc6749) — roles (§1.1), authorization endpoint (§3.1), grant types (§4).
- [RFC 7636 — Proof Key for Code Exchange by OAuth Public Clients (PKCE)](https://www.rfc-editor.org/rfc/rfc7636).
- [RFC 9700 — Best Current Practice for OAuth 2.0 Security](https://www.rfc-editor.org/rfc/rfc9700) (BCP 240, January 2025) — redirect-based flow protection (§2.1), implicit grant deprecation (§2.1.2), ROPC prohibition (§2.4), and the attack catalogue in §4: insufficient redirect URI validation (§4.1), Referer leakage (§4.2), browser history (§4.3), mix-up (§4.4), code injection (§4.5), CSRF (§4.7), PKCE downgrade (§4.8), open redirection (§4.11), clickjacking (§4.16).
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) — ID token (§2), `nonce` (§3.1.2.1, §3.1.3.7), ID token validation (§3.1.3.7).
- [OASIS SAML V2.0 Standard](https://docs.oasis-open.org/security/saml/v2.0/) — `saml-core-2.0-os` (assertions and protocols), `saml-bindings-2.0-os` (HTTP-Redirect §3.4, HTTP-POST §3.5), `saml-profiles-2.0-os` (Web Browser SSO §4.1). **OASIS Standard, 15 March 2005 — not an RFC.**
- [W3C XML Signature Syntax and Processing Version 1.1](https://www.w3.org/TR/xmldsig-core1/) — W3C Recommendation, 11 April 2013.
- [W3C Canonical XML Version 1.0](https://www.w3.org/TR/xml-c14n) — W3C Recommendation, 15 March 2001; the comment-handling rules underlying the canonicalization attacks.
- Somorovsky, Mayer, Schwenk, Kampmann, Jensen — *On Breaking SAML: Be Whoever You Want to Be* (USENIX Security 2012) — the paper that catalogued the XSW variants.
- [OWASP Web Security Testing Guide — Testing for OAuth Weaknesses (WSTG-ATHZ-05, a WSTG v5.0-dev addition not present in stable v4.2)](https://owasp.org/www-project-web-security-testing-guide/).

---

## Related

- [[OAuth-Redirect-URI-Attacks]] — browser-side bypass of `redirect_uri` validation to steal an authorization code.
- [[OAuth-State-CSRF-and-Account-Linking]] — CSRF against the OAuth callback and account-linking takeover.
- [[OAuth-Token-Leakage]] — how codes and tokens escape the browser, and PKCE downgrade.
- [[OIDC-ID-Token-Attacks]] — `nonce`, `iss` and `aud` failures on a browser-delivered `id_token`.
- [[SAML-Signature-Wrapping]] — XSW against SAML assertion consumers.
- [[SAML-Signature-Exclusion-and-Comment-Injection]] — unsigned assertions and canonicalization identity spoofing.
- [[SAML-Replay-and-RelayState-Abuse]] — cross-SP assertion replay and `RelayState` open redirect.
- [[SSO-Testing-Tooling]] — Burp, SAML Raider, EsPReSSO and `jwt_tool` for federated flows.
- [[JSON-Web-Tokens(JWT)]] — the signature-verification attack surface every `id_token` inherits.
- [[Cross-site-Request-Forgery-(CSRF-XSRF)]] — the primitive behind every missing-`state` finding.
- [[Unvalidated-Redirects-and-Forwards]] — the open-redirect primitive that turns exact `redirect_uri` matching into a bypass.
- [[XML-eXternal-entity(XXE)-Injection]] — XXE in the SAML assertion consumer.
- [[Session-Management/Session-Management|Session Management]] — what the SP actually issues once an assertion or token is accepted.
- [[Authentication-Testing]] — the non-federated half of the authentication attack surface.
