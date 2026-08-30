# Understanding DOM-Based Cross-Site Scripting (DOM XSS)

## What are Sinks in DOM XSS?

**Sinks** are the specific JavaScript functions, properties, or methods that handle data in a way that causes execution or rendering of attacker-controlled input, leading to potential DOM-based Cross-Site Scripting (XSS) vulnerabilities. When untrusted data flows into these sinks without proper sanitization or validation, it may result in malicious script execution in the victim's browser.

### Common DOM XSS Sinks

| Sink Type | Sinks / Functions \& Properties | Description |
| :-- | :-- | :-- |
| **DOM Manipulation** | `document.write()`, `document.writeln()`, `element.innerHTML`, `element.outerHTML`, `element.insertAdjacentHTML()`, `element.onevent` (e.g., `onclick`) | Write or insert raw HTML or set event handlers dynamically |
| **Location \& Navigation** | `location`, `location.href`, `location.host`, `location.hostname`, `location.pathname`, `location.search`, `location.protocol`, `location.assign()`, `location.replace()` | Control page URL, navigation, or inject injected code via URL manipulation |
| **Window \& DOM APIs** | `open()`, `document.domain` | Open new windows or manipulate domain for same-origin policy |
| **AJAX and XMLHttpRequest** | `XMLHttpRequest.open()`, `XMLHttpRequest.send()`, `jQuery.ajax()`, `$.ajax()` | Send or load data dynamically, possibly injecting or loading unsafe scripts |
| **JavaScript Code Execution** | `eval()`, `Function()`, `setTimeout()`, `setInterval()`, `setImmediate()`, `execScript()`, `execCommand()`, `range.createContextualFragment()` | Execute strings as code or manipulate DOM fragments from HTML strings |
| **jQuery Sinks** | `add()`, `after()`, `attr()`, `append()`, `animate()`, `insertAfter()`, `insertBefore()`, `before()`, `html()` | DOM manipulation and attribute setting functions that can inject code |


### Explanation

- These sinks act as execution points for potentially malicious data.
- An attacker uses a controlled source (such as `window.location` or `document.referrer`) to inject data into these sinks.
- If the sink interprets the data as code or raw HTML without sanitization or encoding, malicious scripts run in the context of the victim’s browser, enabling XSS attacks.
- For example, passing attacker data directly into `element.innerHTML` or into `eval()` will run scripts leading to DOM XSS.

### Example from PortSwigger:

```javascript
document.write('<script>alert(document.cookie)</script>');
element.innerHTML = '<img src=x onerror=alert(document.cookie)>';
```

Both cause JavaScript execution from attacker-controlled input, making them dangerous sinks.

### Summary

To protect against DOM XSS:

- Identify where untrusted data reaches these sinks.
- Sanitize or encode data before it hits any sink.
- Prefer using safe alternatives like `textContent` or `setAttribute()` instead of `innerHTML`.
- Avoid eval-like functions when possible.

This understanding of sinks is critical in hunting and mitigating DOM XSS vulnerabilities in modern web applications.

## What is DOM XSS?

DOM-based Cross-Site Scripting (DOM XSS) is a type of client-side vulnerability where malicious scripts are executed as a result of insecure manipulation of the Document Object Model (DOM) by JavaScript on the victim’s browser. Unlike traditional XSS attacks, DOM XSS does not rely on unsafe server responses, but instead on unsafe client-side code that processes untrusted data.

## How DOM XSS Works

- When a web page loads, the browser creates the DOM, a tree-like structure representing the page elements.
- JavaScript interacts with and manipulates the DOM dynamically to create interactive user experiences.
- If JavaScript reads data from sources controlled by attackers (such as URL parameters, URL fragments/hashes, document.referrer, or cookies) and inserts this data into the DOM insecurely, malicious scripts can be executed.
- This typically happens when attacker-supplied inputs flow into **sinks** that execute or render the data as code.

## Common Sources of Untrusted Data

- `window.location` (including `href`, `search`, `hash`, `pathname`)
- `document.referrer`
- `document.URL`
- Cookie values
- `window.name`

## Dangerous Sinks in JavaScript Leading to DOM XSS

These are JavaScript functions or properties that can execute or insert data as code, creating vectors for DOM XSS if passed untrusted data.

### DOM Manipulation Sinks

| Sink Function or Property                      | Description                        |
|--|-|
| `document.write()`, `document.writeln()`      | Write HTML directly to the document |
| `element.innerHTML`, `element.outerHTML`      | Insert HTML content into elements |
| `element.insertAdjacentHTML()`                 | Insert HTML adjacent to an element |
| `element.onevent` (e.g., `onclick`)            | Assign event handlers dynamically |
| `document.domain`                              | Modify domain for same-origin policy |
| `location.*` and methods like `assign()`, `replace()` | Control page navigation and URL manipulation |
| `open()`                                       | Open new browser windows or tabs |
| `XMLHttpRequest.open()`, `XMLHttpRequest.send()` | Handle AJAX requests dynamically |
| `jQuery.ajax()`, `$.ajax()`                     | JQuery AJAX methods |

### Execution-Related Sinks

| Function or Method                             | Description                         |
|--|--|
| `eval()`                                      | Execute a string as JavaScript code |
| `Function()` constructor                      | Create functions from strings       |
| `setTimeout()`, `setInterval()`, `setImmediate()` | Execute code after a delay or asynchronously |
| `execScript()`                                | Execute script in legacy IE browsers |
| `execCommand()`                               | Execute commands in editable content |
| `range.createContextualFragment()`            | Create DOM fragments from HTML strings |
| `crypto.generateCRMFRequest()`                 | Cryptographic request generation with script execution risk |

### jQuery Sinks

| jQuery Methods                                | Description                       |
|----------------------------------------------|---------------------------------|
| `add()`, `after()`, `append()`               | Add or insert HTML elements      |
| `attr()`                                     | Modify element attributes        |
| `animate()`                                  | Animate element CSS properties   |
| `insertAfter()`, `insertBefore()`, `before()` | Insert elements in relation to another |
| `html()`                                     | Set or get HTML content          |


## How to Prevent DOM XSS

- **Avoid using dangerous sinks** with untrusted data.
- Sanitize and encode inputs before inserting them into the DOM.
- Prefer using safe properties like `textContent` or `setAttribute()` when adding user content.
- Avoid using `eval()`, `Function()`, or similar code execution functions.
- Use secure frameworks or libraries that automatically escape untrusted inputs.
- Implement Content Security Policy (CSP) headers to restrict inline JavaScript execution.
- Validate and sanitize URL parameters or fragments before using them.
- Conduct security testing focusing specifically on client-side code and DOM manipulation paths.


## DOM-Based XSS Lab in PHP

This lab demonstrates a DOM-based XSS vulnerability in a simple PHP and JavaScript web application. The PHP code does not reflect user input in the response; instead, JavaScript on the client retrieves attacker-controlled data from the URL and inserts it insecurely into the DOM.

### `dom-xss.php`

```php

<!DOCTYPE html>

<html>
<head>
    <title>DOM XSS Lab Example</title>
</head>
<body>
    <h2>Welcome to the DOM XSS Lab</h2>
    <p id="output"></p>

    <script>
        // Unsafe: Extract 'name' parameter from the URL query string
        // Example: http://192.0.2.31/web-pentest/dom-xss.php?name=Rahul
        // BAD SINK: innerHTML
        const urlParams = new URLSearchParams(window.location.search);
        const name = urlParams.get('name') || '';
        document.getElementById('output').innerHTML = "Hello, " + name + "!"; // Vulnerable
    </script>

</body>
</html>
```

###  How to Use

1. Save this code as `dom-xss.php` in your web server directory.
2. Visit in your browser:
    - `http://localhost/web-pentest/dom-xss.php?name=Rahul`  
      _Output:_ "Hello, Rahul!"
    - `http://localhost/web-pentest/dom-xss.php?name=<img src=x onerror=alert(1)>`
      _Will trigger an alert box!_ (shows the XSS vulnerability)


### Challenge

- Fix the vulnerability by displaying the user's name without executing HTML.
    - *Hint:* Replace `innerHTML` with `textContent`.

```javascript

// Safe version
document.getElementById('output').textContent = "Hello, " + name + "!";

```

###  Explanation

- The vulnerability is entirely in JavaScript: client-side DOM manipulation with attacker-controlled data (`name` URL parameter) gets injected using `innerHTML`.
- The PHP script simply serves the content and does NOT handle user data.
- The danger arises because JavaScript trusts data from the URL and inserts it as HTML, allowing injection.

This simple lab is ideal for learning and demonstrating how DOM-based XSS works—and how easy it is to fix.

### Summary

DOM-based XSS is a critical vulnerability arising from insecure JavaScript code that processes attacker-controlled data and inserts it into the DOM in an unsafe way, leading to script execution in the victim's browser. Understanding and controlling the dangerous sinks where untrusted data might flow is essential to securing modern web applications.

*If you'd like, I can provide code examples demonstrating DOM XSS or mitigation techniques.*


## Advanced DOM-Based XSS Lab in PHP

This lab expands on the basics by including multiple DOM XSS vectors, illustrating various vulnerable DOM sinks, and showing how URL fragments and client-side data can cause DOM XSS vulnerabilities.


###  Lab Files

#### 1. `dom-xss-2.php`

```php

<!DOCTYPE html>

<html>
<head>
    <title>Advanced DOM XSS Lab</title>
</head>
<body>
    <h2>Advanced DOM-Based XSS Demonstration</h2>

    <p id="displayName"></p>
    <p id="displayEvent"></p>
    <p id="displayImage"></p>

    <script>
        // Unsafe: Grab user input from different sources

        // 1. From URL query parameters (e.g., ?name=)
        const params = new URLSearchParams(window.location.search);
        const name = params.get('name') || '';

        // 2. From URL fragment/hash (e.g., #event=)
        const fragment = window.location.hash.substr(1); // Removes '#'
        const fragParams = new URLSearchParams(fragment);
        const event = fragParams.get('event') || '';

        // 3. From window.name property (less common but attacker controllable)
        const imageTag = window.name || '';

        // Vulnerable sinks: dangerous DOM insertions

        // Vulnerable: innerHTML with untrusted parameter
        document.getElementById('displayName').innerHTML = "User: " + name;

        // Vulnerable: setting event handler dynamically
        if (event) {
            document.getElementById('displayEvent').innerHTML = `<button id="btnEvent">Click me</button>`;
            document.getElementById('btnEvent').onclick = function() {
                alert(event); // XSS if event contains attacker JS code
            };
        }

        // Vulnerable: injecting image tag from window.name
        document.getElementById('displayImage').innerHTML = imageTag;

    </script>

    <p>
        Try these URL patterns: <br>
        - <code>?name=John</code> <br>
        - <code>#event=alert('XSS')</code> <br>
        - Use browser console: <code>window.name='&lt;img src=x onerror=alert(2)&gt;'</code> before loading the page
    </p>
</body>
</html>
```



###  How to Use This Lab

1. Save the code as `index.php` in your PHP server directory.
2. Use URLs such as:
    - `http://localhost/web-pentest/dom-xss-2.php?name=Alice`
    - `http://localhost/web-pentest/dom-xss-2.php#event=alert('XSS')`
3. Before loading, run this in your browser console for the window.name example:  
```javascript

window.name = '<img src=x onerror=alert(2)>';

```
4. Refresh or visit the page to see the XSS triggers.


###  Key Points

- This lab shows multiple DOM XSS sinks:
- `innerHTML` used with URL parameter `name`
- setting `onclick` event dynamically from URL fragment `event`
- injecting HTML from `window.name`
- All these inputs come from attacker-controlled sources but are inserted unsafely into the DOM.
- The PHP backend only serves the page; no server-side sanitization is applied for client-side data usage.


### Mitigation Suggestions

- Use `textContent` or `setAttribute` instead of `innerHTML`.
- Never assign event handlers from untrusted input without sanitization.
- Do not directly insert `window.name` or URL fragments without proper validation or encoding.
- Apply client-side and server-side input validation.

**This lab helps deepen understanding of DOM XSS exploitation vectors and the importance of safe DOM handling in web applications.**

## References

- [PortSwigger Web Security Academy — DOM-based vulnerabilities](https://portswigger.net/web-security/dom-based)
- [PortSwigger Web Security Academy — DOM XSS](https://portswigger.net/web-security/cross-site-scripting/dom-based)
- [OWASP Cheat Sheet — DOM based XSS Prevention](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)
- [OWASP WSTG — 4.11.1 Testing for DOM-based Cross Site Scripting (WSTG-CLNT-01)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/01-Testing_for_DOM-based_Cross_Site_Scripting)
- [CWE-79 — Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [W3C — Trusted Types](https://w3c.github.io/trusted-types/dist/spec/)
- [MDN — `Document.write()`](https://developer.mozilla.org/en-US/docs/Web/API/Document/write)

---

## Related
- [[Cross-Site-Scripting(XSS)]] — parent XSS technique overview
- [[XSS-Vulnerable-Code-Analysis]] — finding DOM sources/sinks in code
- [[Content-Security-Policy-Bypass]] — bypassing CSP for DOM XSS
- [[Generic-XSS-Payloads]] — DOM XSS payloads
- [[Blind-XSS]] — related XSS variant
