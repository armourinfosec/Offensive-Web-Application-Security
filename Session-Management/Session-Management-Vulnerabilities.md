# Session Management Vulnerabilities

Session management vulnerabilities arise when applications fail to securely generate, handle, protect, or invalidate user sessions. These weaknesses can result in session hijacking, session fixation, replay attacks, and unauthorized access.

## 1. Predictable Session Identifier

**Description:**
Session identifiers are generated in a predictable manner, such as sequential numbers, timestamps, or easily guessable patterns.

**Impact:**
Attackers can guess or calculate valid session IDs, leading to session hijacking and unauthorized access.

### Testing Steps

1. Intercept multiple login requests using **Burp Proxy**.
2. Capture session cookies (e.g., `session`, `JSESSIONID`, `auth_token`).
3. Log out and log in multiple times using the same and different user accounts.
4. Compare session IDs for:

   * Sequential or incremental values
   * Static prefixes or suffixes
   * Low entropy or repeated patterns
5. Send captured session tokens to **Burp → Sequencer** and analyze randomness and entropy.

### Expected Secure Behavior

- Session identifiers must be long, random, unique, and cryptographically unpredictable.


## 2. Sensitive Information Passed in URL

**Description:**
Sensitive information such as session tokens, authentication tokens, or credentials is passed via URL parameters.

**Impact:**
URLs may be stored in browser history, web server logs, proxy logs, and referrer headers, exposing sensitive data to unauthorized parties.

### Testing Steps

1. Browse the application while monitoring traffic in **Proxy → HTTP history**.
2. Inspect GET requests for sensitive parameters such as:

   * `sessionid`
   * `token`
   * `auth`
   * `password`
3. Review:

   * Browser address bar
   * Burp logs
   * `Referer` headers in subsequent requests
4. Replay the URL in a new browser or incognito session.

### Expected Secure Behavior

* Sensitive information must never be transmitted via URLs.


## 3. Session Identifier Unchanged After Login

**Description:**
The session identifier remains the same before and after successful authentication.

**Impact:**
This allows **session fixation attacks**, where an attacker forces a known session ID and hijacks it after login.

### Testing Steps

1. Access the application without authenticating.
2. Capture the pre-authentication session cookie.
3. Log in and capture the post-authentication session cookie.
4. Compare both session identifiers.
5. Manually inject a known session ID before login and observe whether it persists after authentication.

### Expected Secure Behavior

* A new session ID must be generated immediately after successful authentication.


## 4. Failure to Invalidate Sessions on Logout

**Description:**
Sessions are not properly invalidated when a user logs out or when a session expires.

**Impact:**
An attacker with access to a valid session token can continue accessing the application even after logout.

### Testing Steps

1. Log in and capture an authenticated request.
2. Log out from the application.
3. Replay the captured request using **Burp Repeater**.
4. Observe whether the request is still accepted.

### Expected Secure Behavior

* Logged-out or expired sessions must be invalidated server-side and rejected upon reuse.


## 5. Authentication Request Remains Cached After Logout

**Description:**
Authentication responses are cached by the browser or intermediary caching mechanisms.

**Impact:**
Cached authentication data may be reused for replay attacks or unauthorized access.

### Testing Steps

1. Authenticate and capture the login response.
2. Log out of the application.
3. Use the browser back button to access cached pages.
4. Replay cached authentication responses using **Repeater**.
5. Inspect response headers:

   * `Cache-Control`
   * `Pragma`
   * `Expires`

### Expected Secure Behavior

* Authentication responses must not be cached and should include appropriate cache-control headers.


## 6. Insufficient Session Timeout

**Description:**
Sessions remain active for excessively long periods without user interaction.

**Impact:**
Increases the likelihood of session hijacking if a session token is compromised.

### Testing Steps

1. Log in and remain idle for an extended period.
2. Periodically replay authenticated requests using **Repeater**.
3. Measure how long the session remains valid.
4. Identify differences between inactivity timeout and absolute timeout.

### Expected Secure Behavior

* Sessions should expire after a reasonable period of inactivity and enforce an absolute timeout.


## 7. Insufficient Session Identifier Length

**Description:**
Session identifiers are too short or generated using weak randomness.

**Impact:**
Attackers may brute-force valid session identifiers.

### Testing Steps

1. Capture session cookies.
2. Analyze:

   * Length of the session ID
   * Character set and complexity
3. Send session tokens to **Sequencer** for entropy analysis.
4. Attempt brute-force testing using **Intruder** (where permitted).

### Expected Secure Behavior

* Session identifiers must be sufficiently long and generated using a secure random source.


## 8. Missing Account Logout Feature

**Description:**
The application does not provide a logout mechanism.

**Impact:**
Users cannot terminate active sessions, increasing exposure on shared or public devices.

### Testing Steps

1. Review the application UI for logout functionality.
2. Inspect application endpoints for logout-related URLs.
3. Attempt manual logout via common paths:

   * `/logout`
   * `/signout`
4. Close the browser and attempt to reuse the session.

### Expected Secure Behavior

* A visible logout option must be available and must invalidate the session server-side.


## 9. User Credentials Stored Insecurely

**Description:**
User credentials are stored in plaintext or protected using weak hashing or encryption.

**Impact:**
Compromise of storage systems can lead to full credential disclosure.

### Testing Steps

1. Intercept authentication requests using **Proxy**.
2. Verify whether credentials are:

   * Transmitted in plaintext
   * Reused across multiple requests
3. Review responses for credential leakage.
4. Analyze password reset and profile update functionality.

### Expected Secure Behavior

* Credentials must be securely hashed and never exposed in requests or responses.


## 10. Concurrent User Sessions

**Description:**
Multiple simultaneous sessions are allowed for the same user account.

**Impact:**
Compromised sessions may remain active without detection.

### Testing Steps

1. Log in from Browser A and capture the session cookie.
2. Log in from Browser B or another device.
3. Use both sessions concurrently.
4. Observe whether earlier sessions are invalidated or monitored.

### Expected Secure Behavior

* Applications should restrict, monitor, or allow users to manage concurrent sessions.


## 11. Sensitive Cookie Set as Persistent

**Description:**
Sensitive session cookies are configured with persistence attributes.

**Impact:**
Persistent cookies are more vulnerable to theft and misuse.

### Testing Steps

1. Inspect cookies in **Proxy → HTTP history**.
2. Check for `Expires` or `Max-Age` attributes.
3. Close and reopen the browser.

### Expected Secure Behavior

* Session cookies should expire when the browser session ends.


## 12. Secure Flag Not Set on Sensitive Cookie

**Description:**
Cookies are missing the `Secure` attribute.

**Impact:**
Cookies may be transmitted over unencrypted HTTP connections.

### Testing Steps

1. Capture responses that set cookies.
2. Verify presence of the `Secure` flag.
3. Attempt access over HTTP instead of HTTPS.

### Expected Secure Behavior

* Sensitive cookies must always include the `Secure` attribute.


## 13. HttpOnly Flag Not Set on Sensitive Cookie

**Description:**
Cookies are accessible via client-side JavaScript.

**Impact:**
Cookies may be stolen through XSS attacks.

### Testing Steps

1. Inspect cookie attributes in Burp.
2. Confirm whether the `HttpOnly` flag is present.
3. Test XSS payloads attempting to access `document.cookie`.

### Expected Secure Behavior

* Sensitive cookies must be protected using the `HttpOnly` attribute.


## 14. Parent Domain Scope on Sensitive Cookie

**Description:**
Cookies are scoped to the parent domain rather than a specific subdomain.

**Impact:**
A vulnerability in any subdomain can expose shared cookies.

### Testing Steps

1. Inspect the cookie `Domain` attribute.
2. Identify all subdomains under the same scope.
3. Test cookie accessibility from another subdomain.

### Expected Secure Behavior

* Cookies should be scoped to the narrowest domain necessary.


## 15. Unnecessary Sensitive Data Transfer

**Description:**
Sensitive data is transmitted even when it is not required.

**Impact:**
Increases the risk of interception and data leakage.

### Testing Steps

1. Review authenticated requests in **HTTP history**.
2. Identify sensitive parameters transmitted repeatedly.
3. Verify whether each data element is required.

### Expected Secure Behavior

* Sensitive data should only be transmitted when absolutely necessary.

## References

- [OWASP Cheat Sheet — Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP WSTG — 4.6 Session Management Testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/)
- [PortSwigger Web Security Academy — Authentication](https://portswigger.net/web-security/authentication)
- [RFC 6265 — HTTP State Management Mechanism](https://www.rfc-editor.org/rfc/rfc6265.html)
- [MDN — `Set-Cookie`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)
- [CWE-384 — Session Fixation](https://cwe.mitre.org/data/definitions/384.html)
- [CWE-613 — Insufficient Session Expiration](https://cwe.mitre.org/data/definitions/613.html)
- [CWE-330 — Use of Insufficiently Random Values](https://cwe.mitre.org/data/definitions/330.html)
- [OWASP Top 10:2021 — A07 Identification and Authentication Failures](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/)

---

## Related
- [[Session-Management/Session-Management|Session Management]] — how session handling is supposed to work
- [[Types-of-Session-Hijacking]] — concrete session-stealing techniques
- [[Cookie-Attributes]] — flags that mitigate these flaws
- [[Cookies]] — cookie-based session tokens
- [[Web-Application-Penetration-Test]] — parent topic hub
- [[Session-Fixation]] — case 3 in depth, with delivery vectors and the regeneration fix
- [[Session-Token-Entropy-Testing]] — cases 1 and 7 in depth, with a measurement procedure
- [[Logout-and-Session-Timeout-Testing]] — cases 4, 5, 6 and 8 in depth
- [[Concurrent-Session-Handling]] — case 10 in depth, as a revocation matrix
- [[Session-Puzzling]] — a sixteenth case this catalogue does not yet cover (WSTG-SESS-08)
