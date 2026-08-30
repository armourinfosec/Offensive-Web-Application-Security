# Web Fundamentals

## What is HTTP/HTTPS?

- **HTTP** stands for **HyperText Transfer Protocol**.
- **HTTPS** is **HTTP Secure** (adds encryption via SSL/TLS).
- HTTP/HTTPS is the **protocol** for transferring HTML (and other resources) between:
  - **Servers** (where websites are hosted)
  - **Clients** (your browser, phone, etc.)
- HTTP defines **how messages are formatted and transmitted**, and what actions servers and browsers should take.

> Example of an HTTP request:
> ```
> GET /index.html HTTP/1.1
> Host: www.example.com
> ```

### HTTP Versions

| Version | Year | Key Features |
|:--------|:----:|:-------------|
| **HTTP/0.9** | 1991 | Very simple; only GET method, raw HTML text only |
| **HTTP/1.0** | 1996 | Added status codes, headers (like Content-Type) |
| **HTTP/1.1** | 1997 | Persistent connections (keep-alive), caching improvements |
| **HTTP/2** | 2015 | Multiplexing (multiple requests in one connection), binary format, faster |
| **HTTP/3** | 2022 | Based on QUIC protocol (UDP instead of TCP), even faster, better for mobile and streaming |

---

## What is HTML?

- **HTML** stands for **HyperText Markup Language**.
- It is **not a protocol**.
- HTML is a **markup language** used to:
  - Structure content on the web (headings, paragraphs, links, tables, images, etc.).
  - Organize information so browsers can display it visually.
- HTML files have the `.html` extension.

> Example of simple HTML:
> ```html
> <html>
>   <head><title>My Page</title></head>
>   <body>
>     <h1>Hello, World!</h1>
>     <p>This is a paragraph.</p>
>   </body>
> </html>
> ```

### HTML Versions

| Version | Year | Key Features |
|:--------|:----:|:-------------|
| **HTML 2.0** | 1995 | First official standard |
| **HTML 3.2** | 1997 | Tables, applets, scripting support |
| **HTML 4.01** | 1999 | Better forms, style sheets (CSS) |
| **XHTML 1.0** | 2000 | Stricter XML-based HTML |
| **HTML5** | 2014 | Video/audio, canvas, responsive design, modern web apps |

---

## How They Work Together

| **HTML** | **HTTP/HTTPS** |
|:--------|:--------------|
| Markup Language | Communication Protocol |
| Structures content | Transfers content |
| Saved in `.html` files | Defines how data moves between browser ↔ server |

1. You type a URL (like `https://example.com`).
2. Browser sends an **HTTP/HTTPS request** to the server.
3. Server responds with an **HTML file**.
4. Browser renders the HTML into a readable web page.

- **HTML** builds the content.  
- **HTTP/HTTPS** moves the content.
- Modern web uses **HTML5** and **HTTP/2** or **HTTP/3** for best performance.

---

## HTML Basics

### Structure and Syntax

- Every HTML document starts with a `<!DOCTYPE html>` declaration.

- The basic structure:

    ```html
    <!DOCTYPE html>
    <html>
      <head>
        <title>Page Title</title>
      </head>
      <body>
        <h1>Main Heading</h1>
        <p>Paragraph of text.</p>
      </body>
    </html>
    ```


### Common Tags

- **Headings**: `<h1>` to `<h6>`, where `<h1>` is the largest.

- **Paragraphs**: `<p>Paragraph text</p>`

- **Links**: `<a href="https://example.com">Link Text</a>`

- **Images**: `<img src="image.jpg" alt="Image Description">`

- **Lists**:

    - Ordered list (`<ol>`) and unordered list (`<ul>`) with list items (`<li>`).


### Forms and Input Elements

- Forms collect user input:

    ```html
    <form action="/submit" method="POST">
      <input type="text" name="username">
      <input type="submit" value="Submit">
    </form>
    ```


### Semantic HTML

- Use meaningful tags:

    - `<article>`, `<section>`, `<header>`, `<footer>`, `<aside>`, `<nav>`.

- Improves SEO and accessibility.


---

## CSS Basics

### CSS Syntax and Selectors

- CSS rules are made of selectors and declarations:

    ```css
    selector {
      property: value;
    }
    ```

- Types of selectors:

    - Class selector: `.class-name`

    - ID selector: `#id-name`

    - Element selector: `p`, `h1`, `div`

    - Pseudo-classes: `:hover`, `:first-child`

    - Attribute selectors: `[type="text"]`


### Box Model

- Describes how elements are rendered:

    - **Content** → **Padding** → **Border** → **Margin**

- Visualization:

    ```text
    +-----------------------------+
    |         Margin              |
    |  +-----------------------+  |
    |  |       Border           | |
    |  |  +------------------+  | |
    |  |  |     Padding       |  | |
    |  |  |  +------------+   |  | |
    |  |  |  |  Content   |   |  | |
    |  |  |  +------------+   |  | |
    |  |  +------------------+  | |
    |  +-----------------------+  |
    +-----------------------------+
    ```


### Positioning and Layout

- `static` (default), `relative`, `absolute`, `fixed`, `sticky`

- Example:

    ```css
    .box {
      position: relative;
      top: 20px;
      left: 10px;
    }
    ```


### Responsive Design

- Use media queries to adapt to different screen sizes:

    ```css
    @media (max-width: 600px) {
      body {
        background-color: lightblue;
      }
    }
    ```

- Mobile-first design is recommended.


### CSS Grid and Flexbox

- **Flexbox** for 1D layouts:

    ```css
    .container {
      display: flex;
      justify-content: center;
      align-items: center;
    }
    ```

- **Grid** for 2D layouts:

    ```css
    .container {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 10px;
    }
    ```


---

## JavaScript Basics

### JavaScript Syntax and Data Types

- Use `let`, `const` (preferred) instead of `var`.

- Common data types:

    - String, Number, Boolean, Array, Object, Null, Undefined.


    Example:

    ```javascript
    const name = "John";
    let age = 30;
    ```


### DOM Manipulation

- Selecting elements and changing content:

    ```javascript
    document.getElementById('demo').innerText = "Hello World!";
    ```

- Adding elements dynamically.


### Event Handling

- Listening for user interactions:

    ```javascript
    document.querySelector('button').addEventListener('click', () => {
      alert('Button clicked!');
    });
    ```


### Basic Functions and Control Structures

- Functions:

    ```javascript
    function greet(name) {
      return `Hello, ${name}!`;
    }
    ```

- Control structures:

    ```javascript
    if (score > 50) {
      console.log("You passed!");
    } else {
      console.log("Try again.");
    }
    ```


### ES6 Features

- Arrow functions:

    ```javascript
    const sum = (a, b) => a + b;
    ```

- Template literals:

    ```javascript
    const message = `Hello, ${userName}!`;
    ```

- Destructuring:

    ```javascript
    const {name, age} = person;
    ```


---

## URL Explained

### Components of a URL

- Example breakdown:

    ```text
    https://www.example.com:443/path/page?query=1#section2
    ```

    - Protocol: `https`

    - Domain: `www.example.com`

    - Port: `443`

    - Path: `/path/page`

    - Query String: `?query=1`

    - Fragment: `#section2`


### URL Schemes

- Common schemes:

    - `http`, `https`, `ftp`, `mailto`, `tel`, `file`


### Query Strings and Parameters

- Structure:

    ```text
    ?key1=value1&key2=value2
    ```

- Multiple parameters are separated by `&`.


### URL Fragment Identifiers

- Navigate to a section within the same page:

    ```html
    <a href="#section2">Go to Section 2</a>
    ```


---

## HTTP Requests and Responses

---

### HTTP Requests

#### What is an HTTP Request?

- A message sent by the client (browser, app) to a server, asking for resources like web pages, files, or data.


#### HTTP Methods

|Method|Purpose|
|:-:|:--|
|GET|Retrieve data|
|POST|Submit data to the server|
|PUT|Update existing data|
|DELETE|Remove data|
|PATCH|Partially update data|
|OPTIONS|Describe communication options|

- Example of a simple GET request using `Fetch API`:

    ```javascript
    fetch('https://api.example.com/data')
      .then(response => response.json())
      .then(data => console.log(data));
    ```


#### Request Structure

An HTTP request typically contains:

1. **Request Line**

    - Example: `GET /index.html HTTP/1.1`

2. **Headers**

    - Provide meta-information about the request.

    - Common headers:

        - `Host`

        - `User-Agent`

        - `Accept`

        - `Authorization`

3. **Body** (optional)

    - Sent with POST, PUT requests.

    - Contains data like JSON, form data, etc.


Example of a POST request body (JSON):

```json
{
  "username": "example",
  "password": "secure123"
}
```

#### Request Headers Example

```http
GET /phpinfo.php HTTP/1.1
Host: 192.0.2.31
Accept-Language: en-GB,en;q=0.9
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Accept-Encoding: gzip, deflate, br
Connection: keep-alive
```

---

### Line-by-Line Explanation:

|**Part**|**Meaning**|
|:--|:--|
|`GET /phpinfo.php HTTP/1.1`|**Request line**: Asking the server to send back the resource `/phpinfo.php` using **HTTP/1.1** protocol. **GET** means _just retrieve_, no upload or update.|
|`Host: 192.0.2.31`|Tells the server which hostname or IP this request is for (important when multiple sites are hosted on the same server).|
|`Accept-Language: en-GB,en;q=0.9`|Browser prefers English (UK) but also accepts general English (`q=0.9` means slightly less preferred).|
|`Upgrade-Insecure-Requests: 1`|Browser prefers to switch from HTTP → HTTPS automatically if possible.|
|`User-Agent: Mozilla/5.0 (X11; Linux x86_64) ... Chrome/135.0.0.0 Safari/537.36`|Identifies the browser and OS making the request: Chrome 135 running on Linux 64-bit. Servers can customize responses based on this.|
|`Accept: text/html,application/xhtml+xml,application/xml;q=0.9,...`|Lists the types of content the browser can handle (HTML, XHTML, XML, images like WebP, etc.). `q=0.9` and others set priority.|
|`Accept-Encoding: gzip, deflate, br`|Browser can handle compressed responses using `gzip`, `deflate`, or `br` (Brotli) to save bandwidth.|
|`Connection: keep-alive`|Tells the server to **keep the TCP connection open** after this request (for speed — reuse the connection for more requests).|

---

> Your **browser** (Chrome 135, Linux) is sending a **GET** request to a server at IP `192.0.2.31`, asking for the file `phpinfo.php`.  
> It says:
>
> - "I prefer English content."
>
> - "I accept compressed files (gzip, br)."
>
> - "Please keep the connection open if possible."
>
> - "I support secure upgrades if available (HTTPS)."
>
>
> The server will respond (if allowed) with the `phpinfo.php` page content — most likely a diagnostic page showing PHP server settings.

---

### HTTP Responses

#### What is an HTTP Response?

- A message sent by the server back to the client in response to an HTTP request.


#### HTTP Status Codes

|Code|Meaning|
|:-:|:--|
|200|OK (Successful response)|
|201|Created (New resource made)|
|400|Bad Request (Client error)|
|401|Unauthorized (Auth needed)|
|403|Forbidden (Access denied)|
|404|Not Found (No resource)|
|500|Internal Server Error|

- Example:

    ```http
    HTTP/1.1 200 OK
    ```


#### Response Structure

An HTTP response typically contains:

1. **Status Line**

    - Example: `HTTP/1.1 200 OK`

2. **Headers**

    - Metadata about the response.

    - Common headers:

        - `Content-Type`

        - `Content-Length`

        - `Set-Cookie`

        - `Cache-Control`

3. **Body** (optional)

    - Carries the data like HTML content, JSON, images, etc.

---

#### Full Response:

```http
HTTP/1.1 200 OK
Date: Wed, 07 May 2025 11:29:24 GMT
Server: Apache/2.4.62 (Debian)
Vary: Accept-Encoding
Content-Length: 90158
Keep-Alive: timeout=5, max=100
Connection: Keep-Alive
Content-Type: text/html; charset=UTF-8
```

---

#### Line-by-Line Explanation:

|**Part**|**Meaning**|
|:--|:--|
|`HTTP/1.1 200 OK`|**Status line**: Request succeeded! Server found the resource and is sending it back.|
|`Date: Wed, 07 May 2025 11:29:24 GMT`|Timestamp when the server processed the request (in UTC/GMT).|
|`Server: Apache/2.4.62 (Debian)`|Server is running **Apache HTTP Server version 2.4.62** on a **Debian Linux** system.|
|`Vary: Accept-Encoding`|Server might return different versions of the response depending on the `Accept-Encoding` header (like gzip, br compression).|
|`Content-Length: 90158`|Size of the body (HTML document) being returned: **about 90 KB** — a reasonably large page.|
|`Keep-Alive: timeout=5, max=100`|This tells the browser: "Keep this connection open for 5 seconds and allow up to 100 requests without reopening." (Improves performance.)|
|`Connection: Keep-Alive`|Confirms that the connection stays open (persistent) instead of closing after a single response.|
|`Content-Type: text/html; charset=UTF-8`|The server is sending **HTML** content, using **UTF-8** encoding (standard for supporting international text).|

> The **Apache server** (on **Debian Linux**) successfully processed the request and is sending back a full **HTML page** (90 KB) using **UTF-8** character encoding.  
> It also supports **persistent connections** to make future requests faster.

---

#### Quick Highlights:

- 200 OK: Request was **successful**.

- Apache 2.4.62 on Debian: Very common **Linux server** setup.

- 90 KB of HTML: Probably a **full webpage** or a **phpinfo()** output.

- UTF-8 Encoding: Supports **multiple languages and symbols**.

- Connection stays **alive**: Better **performance** for browsers.


---

#### Parsing Response Data

- Parsing JSON from a response:

    ```javascript
    fetch('https://api.example.com/user')
      .then(response => response.json())
      .then(user => console.log(user));
    ```

- Parsing Text:

    ```javascript
    fetch('/message')
      .then(response => response.text())
      .then(text => console.log(text));
    ```


#### Important Response Headers

- `Content-Type: application/json`

- `Content-Length: 1234`

- `Set-Cookie: sessionId=abc123`

- `Access-Control-Allow-Origin: *`


#### CORS (Cross-Origin Resource Sharing)

- CORS is a security feature to control cross-domain communication.

- Example CORS header:

    ```text
    Access-Control-Allow-Origin: https://allowed-domain.com
    ```

- Without proper CORS headers, browsers will block the request.


---

## Example: Full HTTP Request-Response Cycle

1. **Client** sends a request:

    ```http
    GET /profile HTTP/1.1
    Host: www.example.com
    ```

2. **Server** responds:

    ```http
    HTTP/1.1 200 OK
    Content-Type: application/json

    {
      "name": "John Doe",
      "age": 30
    }
    ```


---

## Proxy Explained

### Definition and Types of Proxies

- **Forward Proxy**: Represents clients.

- **Reverse Proxy**: Represents servers.

- **Transparent Proxy**, **Anonymous Proxy**.


### Proxy vs. VPN

- **Proxy**: Masks IP for specific apps.

- **VPN**: Encrypts all traffic, changes entire network IP.


### Use Cases and Benefits

- Improve security, load balancing, content filtering, anonymity.


### Setting Up a Proxy Server

- Use software like **Squid**, **Nginx**, or **HAProxy**.

- Basic configuration requires specifying listening port, rules, and targets.


---

## URL Encoding

### Purpose of URL Encoding

- **URL Encoding** ensures that information sent over the Internet is **correctly formatted** and **secure**.

- Certain characters in URLs have special meanings (like `?`, `&`, `/`), and must be **encoded** to prevent misinterpretation.

- Encoding replaces unsafe ASCII characters with a **`%`** followed by two hexadecimal digits.

    Example:

    ```text
    Space (" ") → %20
    ```

- URL encoding is also called **percent-encoding**.


---

### Encoding and Decoding Techniques

#### Encoding in JavaScript

- Encode a URI component:

    ```javascript
    const encoded = encodeURIComponent('Hello World!');
    console.log(encoded); // "Hello%20World%21"
    ```

- Encode a full URI (encodes fewer characters):

    ```javascript
    const fullEncoded = encodeURI('https://example.com/page?name=John Doe');
    console.log(fullEncoded);
    // Output: "https://example.com/page?name=John%20Doe"
    ```


#### Decoding in JavaScript

- Decode an encoded URI component:

    ```javascript
    const decoded = decodeURIComponent('Hello%20World%21');
    console.log(decoded); // "Hello World!"
    ```

- Decode a full URI:

    ```javascript
    const fullDecoded = decodeURI('https://example.com/page?name=John%20Doe');
    console.log(fullDecoded);
    // Output: "https://example.com/page?name=John Doe"
    ```


---

#### Handling Special Characters

- Some characters must always be encoded in URLs:


|Character|Encoded Form|
|:-:|:-:|
|Space|`%20`|
|"|`%22`|
|#|`%23`|
|%|`%25`|
|&|`%26`|
|+|`%2B`|
|/|`%2F`|
|:|`%3A`|
|=|`%3D`|
|?|`%3F`|
|@|`%40`|

- **Note**: Alphanumeric characters (`A–Z`, `a–z`, `0–9`) and a few special symbols (`-`, `_`, `.`, `~`) are safe and do not require encoding.


---

### Base64 Encoding

#### What is Base64 Encoding?

- **Base64** encoding is used to represent **binary data** (such as images, files) in a **text** format.

- Common use cases:

    - Data URLs (`data:` scheme in HTML)

    - Authentication tokens

    - Embedding small images directly into HTML/CSS


#### Base64 Encoding in JavaScript

- Encode a string to Base64:

    ```javascript
    const base64Encoded = btoa('Hello World');
    console.log(base64Encoded); // "SGVsbG8gV29ybGQ="
    ```

- Decode a Base64-encoded string:

    ```javascript
    const base64Decoded = atob('SGVsbG8gV29ybGQ=');
    console.log(base64Decoded); // "Hello World"
    ```


#### Example: Embedding an Image Using Base64

```html
<img src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAUA...">
```

- Useful for avoiding additional HTTP requests for small assets.

- **URL Encoding** ensures safe and accurate transmission of data via URLs.

- **Base64 Encoding** is used for converting binary data into text format, commonly for embedding or transmitting data efficiently.


---

## Robots.txt Explained

### Purpose of Robots.txt

- Instruct web crawlers about which pages to crawl or not.


### Syntax and Directives

- Example:

    ```text
    User-agent: *
    Disallow: /private/
    Allow: /public/
    Sitemap: https://example.com/sitemap.xml
    ```


### Use Cases and Best Practices

- Prevent indexing duplicate pages.

- Hide sensitive areas (but do not rely on it for true security).


### Disallowing Sensitive Files and Directories

- Example:

    ```text
    User-agent: *
    Disallow: /admin/
    Disallow: /config/
    ```

- **Note**: Sensitive files should be protected server-side, not just via robots.txt.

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
- [WHATWG — HTML Living Standard](https://html.spec.whatwg.org/multipage/)
- [WHATWG — URL Living Standard](https://url.spec.whatwg.org/)
- [RFC 4648 — The Base16, Base32, and Base64 Data Encodings](https://www.rfc-editor.org/rfc/rfc4648.html)
- [RFC 9309 — Robots Exclusion Protocol](https://www.rfc-editor.org/rfc/rfc9309.html)
- [MDN — Learn web development](https://developer.mozilla.org/en-US/docs/Learn_web_development)
- [MDN — Same-origin policy](https://developer.mozilla.org/en-US/docs/Web/Security/Same-origin_policy)

---

## Related
- [[Web-Application-Fundamentals]] — parent hub for web fundamentals
- [[Web-Application]] — what a web application is
- [[HTTP-(HyperText-Transfer-Protocol)]] — the core web protocol
- [[Static-Websites-vs-Dynamic-Websites]] — static vs dynamic websites
- [[Web-Application-Penetration-Test]] — applying fundamentals to testing

---
