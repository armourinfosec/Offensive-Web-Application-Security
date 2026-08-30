# Cookies vs Sessions

## Cookies vs Sessions

### 1. Definition

#### Cookies

- Small pieces of data stored on the client (browser).

- Automatically sent with every HTTP request to the same domain/path.

#### Sessions

- Data stored on the server.

- The client only stores a session identifier (Session ID), usually in a cookie.


### 2. Storage Location

| Aspect          | Cookies              | Sessions         |
| --------------- | -------------------- | ---------------- |
| Stored on       | Client (browser)     | Server           |
| Data visibility | User can view/modify | Hidden from user |
| Size limit      | ~4 KB per cookie     | Server-dependent |


### 3. Security

#### Cookies

- Vulnerable if:

  - No `Secure` flag → sent over HTTP
  
  - No `HttpOnly` → accessible via JavaScript (XSS risk)

  - No `SameSite` → CSRF risk

- Can be modified by the user.

#### Sessions

- More secure because:

  - Sensitive data stays server-side
  
  - Only a random session ID is exposed

- Still vulnerable to:

  - Session fixation
  
  - Session hijacking
  
  - Improper logout / no invalidation


### 4. Authentication Usage

#### Cookies

- Often store:

  - Session IDs
  
  - JWTs
  
  - User preferences

- Should never store sensitive data (passwords, tokens in plaintext).

#### Sessions

- Commonly used for:

  - User authentication
  
  - Authorization state
  
  - Temporary user data


### 5. Lifetime Management

| Feature         | Cookies                         | Sessions                       |
| --------------- | ------------------------------- | ------------------------------ |
| Expiration      | Client-controlled               | Server-controlled              |
| Persistence     | Can persist after browser close | Usually ends on logout/timeout |
| Logout handling | Must delete cookie              | Must invalidate session        |


### 6. Performance & Scalability

#### Cookies

- Sent with every request → increases request size

- No server storage required

#### Sessions

- Require server memory or storage

- Can be scaled using:

  - Redis
  
  - Database-backed sessions
  
  - Sticky sessions


### 7. Typical Attacks

| Attack           | Cookies                    | Sessions                  |
| ---------------- | -------------------------- | ------------------------- |
| XSS              | High risk without HttpOnly | Session ID theft          |
| CSRF             | High without SameSite      | Depends on implementation |
| Session Fixation | Possible                   | Common if misconfigured   |
| Hijacking        | Yes                        | Yes                       |


### 8. Best Practice (Recommended)

- Use sessions for authentication

- Store only a random, high-entropy session ID in a cookie

- Apply cookie flags:

  - `Secure`
  
  - `HttpOnly`
  
  - `SameSite`

- Invalidate sessions on:

  - Logout
  
  - Password change
  
  - Timeout


### Quick Summary

| Feature              | Cookies | Sessions    |
| -------------------- | ------- | ----------- |
| Client storage       | Yes     | No          |
| Server storage       | No      | Yes         |
| Secure by default    | No      | More secure |
| Recommended for auth | No       | Yes           |

## Related
- [[Cookies]] — cookie fundamentals
- [[Session-Management/Session-Management|Session Management]] — server-side session handling
- [[Cookies-vs-Sessions-vs-Authentication-Tokens-(JWT)]] — adds JWT to the comparison
- [[Cookie-Attributes]] — cookie security flags
