# HTTP Methods: API Endpoint vs Server Level

- HTTP methods can behave differently depending on whether you're interacting with:

	1. **An API Endpoint** (application layer)

	2. **A Web Server** (server/infrastructure layer)

---

## API Endpoint Level

- At the API level, methods are used to perform operations on resources.

### Example

- API Endpoint:

```http
https://api.example.com/users
```

- Supported methods:

| Method | Action |
|----------|----------|
| GET | Retrieve users |
| POST | Create user |
| PUT | Replace user |
| PATCH | Update user |
| DELETE | Delete user |

### Requests

- Retrieve users:

```http
GET /users HTTP/1.1
Host: api.example.com
```

- Create user:

```http
POST /users HTTP/1.1
Host: api.example.com
Content-Type: application/json

{
  "name": "John"
}
```

- Delete user:

```http
DELETE /users/1 HTTP/1.1
Host: api.example.com
```

### Typical Response

```http
HTTP/1.1 405 Method Not Allowed
Allow: GET, POST
```

> This means the endpoint exists, but the requested method is not implemented.

---

## Server Level

At the server level, HTTP methods are handled by the web server itself before reaching the application.

- Examples:

	- Apache

	- Nginx

	- IIS

	- Tomcat

### Example

- Requesting the root page:

```http
GET / HTTP/1.1
Host: example.com
```

- The server directly serves:

```http
HTTP/1.1 200 OK
Content-Type: text/html
```

---

### HEAD at Server Level

- Most web servers automatically support HEAD.

#### Request

```http
HEAD / HTTP/1.1
Host: example.com
```

#### Response

```http
HTTP/1.1 200 OK
Server: nginx
Content-Length: 10240
```

- No body is returned.

---

### OPTIONS at Server Level

- Used to discover supported methods.

#### Request

```http
OPTIONS / HTTP/1.1
Host: example.com
```

#### Response

```http
HTTP/1.1 200 OK
Allow: GET, HEAD, POST, OPTIONS
```

- Useful during enumeration.

---

### TRACE at Server Level

- Some servers expose TRACE directly.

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

> Often disabled for security reasons.

---

## Enumeration Perspective

### Server-Level Methods

- Check what the web server supports:

```bash
curl -X OPTIONS http://target
```

```bash
nmap --script http-methods <target>
```

```bash
nmap -v -sT -sV -A -Pn --script http-methods -p 80 192.0.2.52
```

```bash
nmap -v -sT -sV -A -O -p 80 --script=http-methods.nse --script-args http-methods.url-path='/webdav/' 192.0.2.71
```

```bash
curl -v -X PUT -d "<?php phpinfo(); ?>" http://192.0.2.71/webdav/phpinfo.php --proxy 127.0.0.1:8080
```

- Possible output:

```text
Supported Methods:
GET HEAD POST OPTIONS
```

- This reveals methods enabled by the server.

---

### API-Level Methods

- Check what a specific endpoint supports:

```bash
curl -X OPTIONS https://api.example.com/users -i
```

- Response:

```http
Allow: GET, POST, PUT, DELETE
```

- Different endpoints may support different methods.

> Example:

```text
/api/users      -> GET POST
/api/admin      -> GET POST DELETE
/api/profile    -> GET PATCH
```

---

## Real Example

### Server

```http
https://example.com
```

- Supported methods:

```text
GET
HEAD
OPTIONS
```

---

### API Endpoint

```http
https://example.com/api/users
```

- Supported methods:

```text
GET
POST
PUT
PATCH
DELETE
```

- The web server only understands HTTP.

- The API application implements business logic and decides what methods each endpoint accepts.

---

## Pentesting View

### Server-Level Testing

- Focus on:

	- OPTIONS

	- TRACE

	- PUT

	- DELETE

	- WebDAV methods

> Example:

```bash
nmap --script http-methods <target>
```

- Goal:

	- Find dangerous methods

	- Upload files

	- WebDAV abuse

	- TRACE/XST issues

---

### API-Level Testing

- Focus on:

	- Unauthorized access

	- IDOR

	- Mass assignment

	- Method bypasses

	- Verb tampering

- Example:

```bash
curl -X DELETE https://api.example.com/users/1
```

- Questions:

	- Is authentication required?

	- Does DELETE actually work?

	- Can PATCH modify restricted fields?

---

## Key Difference

| Aspect | Server Level | API Endpoint Level |
|----------|----------|----------|
| Controlled By | Apache/Nginx/IIS | Application Code |
| Scope | Entire website/server | Specific endpoint |
| Common Methods | GET, HEAD, OPTIONS, TRACE | GET, POST, PUT, PATCH, DELETE |
| Enumeration Goal | Misconfigurations | Business Logic Flaws |
| Pentest Focus | WebDAV, TRACE, PUT | AuthZ/AuthN, IDOR, API Abuse |

### Rule of Thumb

- **Server-level methods tell you what the web server allows.**

- **API-level methods tell you what the application allows for a specific resource.**

## References

- [RFC 9110 §9 — HTTP Methods](https://www.rfc-editor.org/rfc/rfc9110.html#name-methods)
- [RFC 9110 §15.5.6 — 405 Method Not Allowed](https://www.rfc-editor.org/rfc/rfc9110.html#name-405-method-not-allowed)
- [RFC 9110 §10.2.1 — the `Allow` response header field](https://www.rfc-editor.org/rfc/rfc9110.html#name-allow)
- [MDN — HTTP request methods](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Methods)
- [OWASP WSTG — 4.2.6 Test HTTP Methods (WSTG-CONF-06)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods)
- [CWE-650 — Trusting HTTP Permission Methods on the Server Side](https://cwe.mitre.org/data/definitions/650.html)

---

## Related
- [[HTTP-(HyperText-Transfer-Protocol)]] — underlying HTTP method semantics
- [[API-HTTP-Methods-Lab]] — lab to practice the distinction
- [[Web-Application-Fundamentals]] — parent hub for web fundamentals
- [[Web-Application-Penetration-Test]] — relevance during web testing
