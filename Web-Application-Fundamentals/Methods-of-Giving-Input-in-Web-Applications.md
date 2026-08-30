# Methods of Giving Input in Web Applications

Web applications accept user input through multiple channels, often exploited during security testing. Below are the common input vectors:


## 1⃣ URL Input Parameters – `GET` Method

Parameters passed directly in the URL as **query strings**.

```http
GET /page.php?name=<h1>hi</h1> HTTP/1.1
```

 **Example**:

```text
http://192.0.2.200/mutillidae/index.php?page=browser-info.php&n=<h1>hi</h1>
```


## 2⃣ HTML Form Inputs – `GET` / `POST` Methods

Inputs submitted through HTML forms using either GET or POST.

```html
<form action="login.php" method="POST">
  <input name="username" value="<h1>hi</h1>" />
</form>
```

- `GET`: Appends data to URL

- `POST`: Sends data in request body



## 3⃣ HTTP Headers – Request URI / Referrer / URL Injection (`GET`)

Manipulation via headers or URLs.

```http
GET /index.php?page=info.php&n=<h1>hi</h1> HTTP/1.1
Referer: http://example.com/page.php?n=<script>alert(1)</script>
```


## 4⃣ User-Agent Header – `GET` / `POST`

Injected payload in the `User-Agent` string.

```http
User-Agent: Mozilla/5.0 <h1>hi</h1> Chrome/90.0
```


## 5⃣ Cookie Header – `GET` / `POST`

Cookies can carry custom name/value input pairs.

```http
Cookie: PHPSESSID=abc123; n=<h1>HI</h1>
```

 **Example**:

```text
Cookie: showhints=1; n=<h1>HI</h1>; acgroupswithpersist=nada
```


## 6⃣ X-Forwarded Headers – `GET` / `POST`

Spoofing client IP or injecting payloads via custom proxy headers.

```http
POST /php/process-server.php HTTP/1.1
Host: 192.0.2.45
X-Forwarded-For: <h1>hi</h1>
X-ProxyUser-IP: <h1>Hi</h1>
```

 Other headers:

- `X-Forwarded-For`

- `X-Forwarded-Host`

- `X-Client-IP`

- `X-Remote-IP`

- `X-Remote-Addr`

- `X-Host`



## 7⃣ File Name Fields – `GET` / `POST`

Injecting data via file names during upload or reference.

 **Example**:

```bash
filename="<h1>test.php</h1>"
```

## Related
- [[Parameter]] — parameters as input carriers
- [[Identify-Application-Entry-Points]] — input points become entry points
- HTTP-Methods — methods that deliver input
- [[Web-Applications-Attacks-and-Bypasses]] — attacks driven by malicious input
