# HTTP (HyperText Transfer Protocol)

- HTTP (HyperText Transfer Protocol) is the foundation of communication on the World Wide Web. It is an application-layer protocol that enables clients (such as web browsers, mobile apps, and APIs) to communicate with web servers.

- HTTP follows a **request-response model**, where a client sends a request and the server returns a response.

---

## Why HTTP Exists

- HTTP was designed to:

	- Transfer web pages and resources

	- Enable communication between clients and servers

	- Standardize data exchange across the internet

	- Support distributed systems and web applications

> Without HTTP, browsers would not be able to retrieve websites, APIs would not function, and web applications could not communicate.

---

## HTTP Communication Flow

```text
+---------+                           +---------+
| Browser | -------- Request -------> | Server  |
| Client  | <------- Response --------|         |
+---------+                           +---------+
```

> Example:

```text
User enters:
https://example.com
```

```text
Browser sends:
GET / HTTP/1.1
```

```text
Server responds:
HTTP/1.1 200 OK
```

---

## HTTP Request Lifecycle

1. User enters URL

2. DNS Lookup

3. TCP Connection

4. TLS Handshake (HTTPS)

5. HTTP Request Sent

6. Server Processes Request

7. HTTP Response Returned

8. Browser Renders Page

---

## HTTP Request Structure

```http
GET /login HTTP/1.1
Host: example.com
User-Agent: Mozilla/5.0
Accept: text/html

Body (Optional)
```

### Components

#### Request Line

```http
GET /login HTTP/1.1
```

- Contains:

| Part | Description |
|--------|-------------|
| GET | HTTP Method |
| /login | Resource Path |
| HTTP/1.1 | Protocol Version |

#### Headers

- Provide additional information about the request.

```http
Host: example.com
User-Agent: Mozilla/5.0
Accept: application/json
```

#### Body

- Used mainly in:

	- POST

	- PUT

	- PATCH

- Example:

```json
{
  "username": "admin",
  "password": "password123"
}
```

---

## HTTP Response Structure

```http
HTTP/1.1 200 OK
Content-Type: text/html
Content-Length: 1256

<html>
...
</html>
```

### Components

#### Status Line

```http
HTTP/1.1 200 OK
```

- Contains:

| Part | Description |
|---------|------------|
| HTTP/1.1 | Version |
| 200 | Status Code |
| OK | Status Message |

#### Response Headers

```http
Server: nginx
Content-Type: application/json
Cache-Control: no-cache
```

#### Response Body

```json
{
  "message": "Login Successful"
}
```

---

## HTTP Methods

### GET

- Retrieve data from the server.

- Should not modify server-side data.

- Parameters are typically sent in the URL.

#### Request

```http
GET /users HTTP/1.1
Host: api.example.com
Accept: application/json
```

#### Response

```http
HTTP/1.1 200 OK
Content-Type: application/json

[
  {
    "id": 1,
    "name": "John"
  },
  {
    "id": 2,
    "name": "Alice"
  }
]
```

#### Example

```bash
curl -X GET https://api.example.com/users
```

---

### POST

- Create a new resource.
- Data is sent in the request body.

#### Request

```http
POST /users HTTP/1.1
Host: api.example.com
Content-Type: application/json

{
  "name": "John",
  "email": "john@example.com"
}
```

#### Response

```http
HTTP/1.1 201 Created
Content-Type: application/json

{
  "id": 3,
  "name": "John",
  "email": "john@example.com"
}
```

#### Example

```bash
curl -X POST https://api.example.com/users \
-H "Content-Type: application/json" \
-d '{"name":"John","email":"john@example.com"}'
```

---

### PUT

- Replace an existing resource entirely.
- Missing fields may be overwritten.

#### Request

```http
PUT /users/1 HTTP/1.1
Host: api.example.com
Content-Type: application/json

{
  "name": "John Smith",
  "email": "johnsmith@example.com"
}
```

#### Response

```http
HTTP/1.1 200 OK
Content-Type: application/json

{
  "id": 1,
  "name": "John Smith",
  "email": "johnsmith@example.com"
}
```

#### Example

```bash
curl -X PUT https://api.example.com/users/1 \
-H "Content-Type: application/json" \
-d '{"name":"John Smith","email":"johnsmith@example.com"}'
```

---

### PATCH

- Update specific fields of a resource.
- Only changed fields are sent.

#### Request

```http
PATCH /users/1 HTTP/1.1
Host: api.example.com
Content-Type: application/json

{
  "email": "newemail@example.com"
}
```

#### Response

```http
HTTP/1.1 200 OK
Content-Type: application/json

{
  "id": 1,
  "name": "John",
  "email": "newemail@example.com"
}
```

#### Example

```bash
curl -X PATCH https://api.example.com/users/1 \
-H "Content-Type: application/json" \
-d '{"email":"newemail@example.com"}'
```

---

### DELETE

- Remove a resource from the server.

#### Request

```http
DELETE /users/1 HTTP/1.1
Host: api.example.com
```

#### Response

```http
HTTP/1.1 204 No Content
```

#### Example

```bash
curl -X DELETE https://api.example.com/users/1
```

---

### HEAD

- Returns only response headers.
- No response body is returned.

#### Request

```http
HEAD / HTTP/1.1
Host: example.com
```

#### Response

```http
HTTP/1.1 200 OK
Server: nginx
Content-Type: text/html
Content-Length: 10240
Last-Modified: Mon, 22 Jun 2026 10:00:00 GMT
```

#### Example

```bash
curl -I https://example.com
```

#### Useful For

- Banner grabbing
- File existence checks
- Content-Length discovery
- Reconnaissance

---

### OPTIONS

- Shows supported HTTP methods for a resource.
- Often used during CORS preflight requests.

#### Request

```http
OPTIONS /api HTTP/1.1
Host: api.example.com
```

#### Response

```http
HTTP/1.1 200 OK
Allow: GET, POST, PUT, DELETE
```

#### Example

```bash
curl -X OPTIONS https://api.example.com/api -i
```

---

### TRACE

- Echoes the received request back to the client.
- Primarily used for diagnostics and debugging.

#### Request

```http
TRACE / HTTP/1.1
Host: example.com
```

#### Response

```http
HTTP/1.1 200 OK
Content-Type: message/http

TRACE / HTTP/1.1
Host: example.com
```

#### Example

```bash
curl -X TRACE https://example.com
```

#### Security Concerns

If enabled, TRACE may contribute to:

- Cross-Site Tracing (XST)
- Information disclosure
- Session cookie exposure in misconfigured environments

---

### Quick Reference Table

| Method | Purpose | Request Body | Idempotent |
|----------|----------|----------|----------|
| GET | Retrieve data | No | Yes |
| POST | Create resource | Yes | No |
| PUT | Replace resource | Yes | Yes |
| PATCH | Partial update | Yes | No |
| DELETE | Remove resource | No | Yes |
| HEAD | Headers only | No | Yes |
| OPTIONS | Supported methods | No | Yes |
| TRACE | Diagnostic echo | No | Yes |

---

## HTTP Status Codes

### 1xx Informational

| Code | Meaning |
|--------|---------|
| 100 | Continue |
| 101 | Switching Protocols |
| 102 | Processing |

---

### 2xx Success

| Code | Meaning |
|--------|---------|
| 200 | OK |
| 201 | Created |
| 202 | Accepted |
| 204 | No Content |

---

### 3xx Redirection

| Code | Meaning |
|--------|---------|
| 301 | Moved Permanently |
| 302 | Found |
| 303 | See Other |
| 307 | Temporary Redirect |
| 308 | Permanent Redirect |

---

### 4xx Client Errors

| Code | Meaning |
|--------|---------|
| 400 | Bad Request |
| 401 | Unauthorized |
| 403 | Forbidden |
| 404 | Not Found |
| 405 | Method Not Allowed |
| 406 | Not Acceptable |
| 408 | Request Timeout |
| 409 | Conflict |
| 429 | Too Many Requests |

---

### 5xx Server Errors

| Code | Meaning |
|--------|---------|
| 500 | Internal Server Error |
| 501 | Not Implemented |
| 502 | Bad Gateway |
| 503 | Service Unavailable |
| 504 | Gateway Timeout |
| 505 | HTTP Version Not Supported |

---

## Important HTTP Headers

### Request Headers

#### Host

```http
Host: example.com
```

#### User-Agent

- Identifies the client.

```http
User-Agent: Mozilla/5.0
```

#### Authorization

- Used for authentication.

```http
Authorization: Bearer eyJhb...
```

#### Cookie

- Maintains sessions.

```http
Cookie: sessionid=12345
```

#### Referer

- Shows the previous page.

```http
Referer: https://google.com
```

#### Origin

- Important for CORS.

```http
Origin: https://example.com
```



---

## Response Headers

### Server

- May reveal technology stack.

```http
Server: nginx
```


### Set-Cookie

- Creates session cookies.

```http
Set-Cookie: sessionid=abc123
```

### Content-Type

```http
Content-Type: application/json
```

- Defines response format.

### Cache-Control

- Controls caching behavior.

```http
Cache-Control: no-cache
```

---

## Cookies and Sessions

### Cookie Creation

```http
Set-Cookie: sessionid=abc123
```

### Cookie Usage

```http
Cookie: sessionid=abc123
```

Flow:

```text
Login
  ↓
Server Issues Session Cookie
  ↓
Browser Stores Cookie
  ↓
Browser Sends Cookie on Every Request
```

---

## HTTPS (Secure HTTP)

HTTPS = HTTP + TLS Encryption

```text
Browser
    │
 TLS
Encrypted
    │
Server
```

Benefits:

- Confidentiality
- Integrity
- Authentication

Default Port:

```text
HTTPS → 443
HTTP  → 80
```

---

## HTTP Versions

### HTTP/0.9

- GET only

- No headers

### HTTP/1.0

- One request per connection

### HTTP/1.1

- Persistent connections

- Host header support

- Chunked transfer encoding

### HTTP/2

- Features:

	- Multiplexing

	- Header compression

	- Binary protocol

	- Faster page loads

### HTTP/3

Built on:

```text
QUIC + UDP
```

Benefits:

- Lower latency
- Faster connection establishment
- Better mobile performance

---

## Common Content Types

```http
Content-Type: text/html
```

| Type | Description |
|--------|-------------|
| text/html | HTML |
| text/plain | Plain Text |
| application/json | JSON |
| application/xml | XML |
| multipart/form-data | File Upload |
| application/pdf | PDF |
| image/png | PNG Image |

---

## HTTP Authentication

### Basic Authentication

```http
Authorization: Basic dXNlcjpwYXNz
```

Base64 Encoded:

```text
username:password
```

---

### Bearer Token

```http
Authorization: Bearer eyJhb...
```

Common with:

- OAuth
- JWT
- APIs

---

### API Key

```http
X-API-Key: abc123xyz
```

---

## HTTP Security Headers

### HSTS

```http
Strict-Transport-Security
```

Forces HTTPS.

---

### CSP

```http
Content-Security-Policy
```

Mitigates XSS.

---

### X-Frame-Options

```http
X-Frame-Options: DENY
```

Prevents clickjacking.

---

### X-Content-Type-Options

```http
X-Content-Type-Options: nosniff
```

Stops MIME sniffing.

---

### Referrer-Policy

```http
Referrer-Policy: no-referrer
```

Protects privacy.

---

## HTTP Security Issues

### SQL Injection

```http
?id=1' OR '1'='1
```

---

### Cross-Site Scripting (XSS)

```html
<script>alert(1)</script>
```

---

### CSRF

Victim performs actions unknowingly.

---

### SSRF

Server makes unintended requests.

---

### HTTP Request Smuggling

Abusing parsing differences between proxies and servers.

---

### Host Header Injection

Manipulating:

```http
Host: attacker.com
```

---

### Open Redirect

```http
https://site.com/redirect?url=evil.com
```

---

## HTTP in Penetration Testing

Common tools:

```bash
curl
wget
Burp Suite
OWASP ZAP
Postman
HTTPie
Nmap NSE Scripts
```

Example:

```bash
curl -i https://example.com
```

```bash
curl -X POST https://example.com/login \
-d "username=admin&password=test"
```

---

## HTTP vs HTTPS

| Feature | HTTP | HTTPS |
|----------|-------|--------|
| Encryption | No | Yes |
| Port | 80 | 443 |
| Confidentiality | No | Yes |
| Integrity | No | Yes |
| Authentication | No | Yes |
| SEO Ranking | Lower | Higher |

---

## Quick Summary

- HTTP is the protocol used for web communication.

- It follows a request-response model.

- Clients send requests; servers return responses.

- Methods define actions (GET, POST, PUT, DELETE).

- Status codes indicate outcomes.

- Headers carry metadata.

- Cookies maintain sessions.

- HTTPS secures communication using TLS.

- HTTP/2 and HTTP/3 improve performance.

- Understanding HTTP is essential for web development, API testing, bug bounty hunting, and penetration testing.

## References

- [RFC 9110 — HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110.html)
- [RFC 9112 — HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112.html)
- [RFC 9113 — HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html)
- [RFC 9114 — HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html)
- [RFC 6265 — HTTP State Management Mechanism (cookies)](https://www.rfc-editor.org/rfc/rfc6265.html)
- [RFC 3986 — Uniform Resource Identifier (URI): Generic Syntax](https://www.rfc-editor.org/rfc/rfc3986.html)
- [MDN — HTTP reference](https://developer.mozilla.org/en-US/docs/Web/HTTP)
- [MDN — HTTP response status codes](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Status)
- [MDN — HTTP request methods](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Methods)
- [RFC 6455 — The WebSocket Protocol](https://www.rfc-editor.org/rfc/rfc6455.html)
- [RFC 6797 — HTTP Strict Transport Security (HSTS)](https://www.rfc-editor.org/rfc/rfc6797.html)
- [RFC 7617 — The 'Basic' HTTP Authentication Scheme](https://www.rfc-editor.org/rfc/rfc7617.html)
- [RFC 6750 — OAuth 2.0 Bearer Token Usage](https://www.rfc-editor.org/rfc/rfc6750.html)
- [W3C — Content Security Policy Level 3](https://www.w3.org/TR/CSP3/)
- [OWASP WSTG — 4.2 Configuration and Deployment Management Testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/)
- [OWASP Cheat Sheet — HTTP Headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)

---

## Related
- [[Web-Application-Fundamentals]] — parent hub for web fundamentals
- [[Web-Application-Penetration-Test]] — applying HTTP knowledge to attacks
- [[HTTP-Methods-API-Endpoint-vs-Server-Level]] — how HTTP methods behave at API vs server level
- [[API-HTTP-Methods-Lab]] — hands-on lab exercising HTTP methods
- [[HTTP-2-Protocol-Fundamentals]] — HTTP/2's binary framing layer, frame types, streams and HPACK, in depth beyond the brief version summary above
