# Understanding Static Files and Dynamic Files on a Server Lab

## Objective

Learn the difference between **Static Files** and **Dynamic Files** by creating a simple web server and observing how each type of content is served.

---

## Lab Topology

```text
+------------------+
|  Client Browser  |
+------------------+
          |
          | HTTP Request
          v
+------------------+
|   Web Server     |
|   (Node.js)      |
+------------------+
     |        |
     |        |
     v        v
 Static     Dynamic
 Files      Content
```

---

## Prerequisites

### Debian Repository

- Node.js installed

```bash
apt update
```

```bash
apt install -y nodejs npm
```


- Verify:

```bash
node -v
```

```bash
npm -v
```

```bash
which node
```

```bash
which npm
```

---

## Step 1: Create Lab Directory

```bash
cd /opt
```

```bash
mkdir static-dynamic-lab
```

```bash
cd static-dynamic-lab
```

---

## Step 2: Create Static Files

- Create an HTML page:

```bash
nano index.html
```

```html
<!DOCTYPE html>
<html>
<head>
    <title>Static Page</title>
</head>
<body>
    <h1>Welcome to Static Content</h1>
    <p>This page is stored as a file on the server.</p>
</body>
</html>
```

- Create a CSS file:

```bash
nano style.css
```

```css
body {
    font-family: Arial;
    background: #f5f5f5;
}

h1 {
    color: blue;
}
```

---

## Step 3: Create Dynamic Server

- Create:

```bash
nano server.js
```

```javascript
const http = require('http');
const fs = require('fs');

const server = http.createServer((req, res) => {

    if (req.url === '/') {

        fs.readFile('index.html', (err, data) => {
            res.writeHead(200, {
                'Content-Type': 'text/html'
            });
            res.end(data);
        });

    } else if (req.url === '/dynamic') {

        const currentTime = new Date();

        res.writeHead(200, {
            'Content-Type': 'text/html'
        });

        res.end(`
            <h1>Dynamic Content</h1>
            <p>Current Time: ${currentTime}</p>
        `);

    } else {

        res.writeHead(404);
        res.end('Not Found');
    }

});

server.listen(8080, () => {
    console.log('Server running on port 8080');
});
```

---

## Step 4: Start Server

```bash
node server.js
```

- Output:

```text
Server running on port 8080
```

---

## Step 5: Access Static Page

- Open browser:

```text
http://localhost:8080
```

- Result:

```html
<h1>Welcome to Static Content</h1>
```

- This content comes directly from:

```text
index.html
```

> No processing occurs.

---

## Step 6: Access Dynamic Page

- Open:

```text
http://localhost:8080/dynamic
```

- Result:

```html
<h1>Dynamic Content</h1>
<p>Current Time: Thu Jun 25 2026 14:30:15 GMT+0530</p>
```

- Refresh several times.

> Notice:

```text
Time changes every request
```

> The server generates new content dynamically.

---


## Step 7: Compare Results

|Test|Static|Dynamic|
|---|---|---|
|Content Stored in File|||
|Generated at Runtime|||
|Changes on Refresh|||
|Requires Processing|||
|Database Support||Usually |
|Faster|||

## References

- [MDN — Server-side website programming](https://developer.mozilla.org/en-US/docs/Learn_web_development/Extensions/Server-side)
- [MDN — Client-side web APIs](https://developer.mozilla.org/en-US/docs/Learn_web_development/Extensions/Client-side_APIs)
- [RFC 9110 §8.3 — the `Content-Type` header field](https://www.rfc-editor.org/rfc/rfc9110.html#name-content-type)
- [Apache HTTP Server — Dynamic Content with CGI](https://httpd.apache.org/docs/current/howto/cgi.html)
- [nginx — Serving Static Content](https://docs.nginx.com/nginx/admin-guide/web-server/serving-static-content/)
- [OWASP WSTG — 4.2 Configuration and Deployment Management Testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/)

---

## Related
- [[Static-Files-and-Dynamic-Files-on-the-Server]] — concept behind this lab
- [[Static-Websites-vs-Dynamic-Websites]] — related static vs dynamic distinction
- [[Web-Application-Fundamentals]] — parent hub for web fundamentals
- [[Web-Application-Penetration-Test]] — applying this in testing

---
