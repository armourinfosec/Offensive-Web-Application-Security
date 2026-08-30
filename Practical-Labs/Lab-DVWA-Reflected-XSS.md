# Lab: DVWA Reflected XSS

Get script of your choosing to execute in another user's browser by way of a URL parameter that DVWA copies into the response body without encoding it.

> [!warning] Authorized use only
> Run this only against the disposable target described below, on an isolated host. Bind the
> container to 127.0.0.1 — these applications are deliberately vulnerable, and several ship with
> known-weak credentials.

**Module:** Client-Side-Attacks · **Target:** DVWA v1.10 (`vulnerables/web-dvwa`) · **Difficulty:** Beginner · **Time:** ~40 min · **OWASP:** A03:2021

## Objective

Establish that the `name` parameter on DVWA's Reflected XSS page is written into the HTML response
with no output encoding, prove it by getting a `<script>` element to survive intact into the
document, and then work through the Medium and High implementations to see exactly which class of
payload each one blocks and which it does not. You will finish able to explain why "filter the word
script" is not a defence, and why the only fix that scales is contextual output encoding applied at
the point of rendering.

## Prerequisites

Knowledge:

- How a browser parses HTML and decides that a run of characters is *markup* rather than *text* —
  this distinction is the entire vulnerability.
- The three reflection contexts (HTML body, attribute value, JavaScript string) and why they need
  different encodings. See [[Cross-Site-Scripting(XSS)]].
- The same-origin policy, from [[Same-Origin-Policy]] — it explains what an attacker gains.

Tooling:

- Docker and `curl` for the request/response evidence; a browser to observe execution.
- **Not required:** Burp Suite, which was not installed on the host that produced this transcript.

## Environment Setup

Check the port before binding. On the host that produced this transcript **port 8080 was already
occupied**, so DVWA was bound to **8081**:

```bash
ss -tlnp | grep -E ':(8080|8081)\b' || echo 'both free'
```

```bash
docker run -d --name dvwa -p 127.0.0.1:8081:80 vulnerables/web-dvwa
```

Browse to `http://127.0.0.1:8081/setup.php`, click **Create / Reset Database**, log in at
`/login.php` as `admin` / `password`, and set **DVWA Security** to **Low** on `/security.php`.

```bash
cd /tmp && rm -f dvwa.jar

TOKEN=$(curl -s -c dvwa.jar http://127.0.0.1:8081/login.php \
  | grep -oP "name='user_token' value='\K[0-9a-f]{32}")
curl -s -b dvwa.jar -c dvwa.jar -o /dev/null \
  -d "username=admin&password=password&Login=Login&user_token=${TOKEN}" \
  http://127.0.0.1:8081/login.php

STOKEN=$(curl -s -b dvwa.jar -c dvwa.jar http://127.0.0.1:8081/security.php \
  | grep -oP "name='user_token' value='\K[0-9a-f]{32}")
curl -s -b dvwa.jar -c dvwa.jar -o /dev/null \
  -d "security=low&seclev_submit=Submit&user_token=${STOKEN}" \
  http://127.0.0.1:8081/security.php
```

To watch the payload actually execute you also need the session in a **browser**, not just in the
cookie jar — log in at `http://127.0.0.1:8081/login.php` in a browser window and leave it open.

Verify the endpoint responds before attacking:

```bash
curl -s -b dvwa.jar 'http://127.0.0.1:8081/vulnerabilities/xss_r/?name=test' \
  | grep -o '<pre>Hello [^<]*</pre>'
```

## Walkthrough

### 1. Read the sink

The **Low** implementation:

```php
<?php

header ("X-XSS-Protection: 0");

// Is there any input?
if( array_key_exists( "name", $_GET ) && $_GET[ 'name' ] != NULL ) {
	// Feedback for end user
	$html .= '<pre>Hello ' . $_GET[ 'name' ] . '</pre>';
}

?>
```

The value from `$_GET['name']` is concatenated straight into an HTML string. There is no
`htmlspecialchars()`, no templating engine escaping it on the way out — the parameter *becomes*
markup.

Note the first line as well. `X-XSS-Protection: 0` explicitly disables the legacy browser XSS
filter so the lab behaves consistently. That filter has since been removed from Chromium-based
browsers and was never implemented in Firefox, so today the header is largely vestigial; do not
treat its presence or absence as a control. The header that actually matters here is
`Content-Security-Policy`, and DVWA sends none.

### 2. Establish the baseline

```http
GET /vulnerabilities/xss_r/?name=test HTTP/1.1
Host: 127.0.0.1:8081
Cookie: PHPSESSID=<your session>; security=low
```

```html
<pre>Hello test</pre>
```

You now know the reflection context precisely: **HTML body text, inside a `<pre>` element, not
inside an attribute and not inside a script block.** Determining the context before choosing a
payload is the step beginners skip, and it is why their payloads fail — a payload that works in an
attribute is inert in body text and vice versa.

Confirm that the characters that *make* markup survive, by sending a harmless probe such as
`<b>x</b>` and checking whether the response contains a literal `<b>` or the encoded `&lt;b&gt;`. A
literal angle bracket is the finding; the script tag is only the demonstration.

### 3. Prove execution

```bash
curl -s -b /tmp/dvwa.jar \
  --get --data-urlencode 'name=<script>alert(document.domain)</script>' \
  'http://127.0.0.1:8081/vulnerabilities/xss_r/'
```

```http
GET /vulnerabilities/xss_r/?name=%3Cscript%3Ealert%28document.domain%29%3C%2Fscript%3E HTTP/1.1
Host: 127.0.0.1:8081
Cookie: PHPSESSID=<your session>; security=low
```

The captured response body contains, verbatim:

```html
<pre>Hello <script>alert(document.domain)</script></pre>
```

That is the finding, stated exactly: **the parameter is reflected completely unencoded into the
response body.** The `<` characters reached the browser as `<`, so the parser reads a `script`
element and executes its contents. Open the same URL in the browser window you logged into and the
dialog appears, showing the origin's domain.

> [!note] What the captured evidence is
> The verified transcript for this lab is the **response body** above. The alert dialog is the
> browser's consequence of that body, not a separately captured artefact. In a report, the response
> body is the stronger evidence anyway — it is reproducible with `curl` and does not depend on the
> reader's browser configuration.

`alert(document.domain)` is deliberately chosen over `alert(1)`: it displays the origin the script
is running in, which distinguishes real execution in the target's origin from execution in
`about:blank`, a sandboxed frame, or your own test page. Use it as your default probe.

### 4. Understand what the attacker actually gains

The dialog is a proof of concept, not an impact statement. The script runs in the target's origin,
which means it inherits everything the same-origin policy grants that origin: it can read the DOM,
read and issue authenticated requests with the victim's cookies, and read any non-`HttpOnly` cookie
directly. In DVWA it can therefore drive the password-change form in
[[Lab-DVWA-CSRF]] on the victim's behalf — which is the standard way an XSS finding is escalated
past "an alert box appeared" into an account takeover narrative a stakeholder will act on.

Delivery matters too. This is *reflected* XSS: the payload lives in the URL, so it only fires for
someone who follows a link you crafted. That makes it a social-engineering-dependent finding,
unlike stored XSS which fires for every viewer. Both are real; the difference belongs in the
report's exploitability section, not in the severity rating alone.

### 5. Defeat the Medium filter

Set **DVWA Security** to **Medium**:

```php
	// Get input
	$name = str_replace( '<script>', '', $_GET[ 'name' ] );
```

One literal string is removed. Three independent weaknesses:

- **It is case-sensitive.** `str_replace` does not fold case, so `<SCRIPT>` and `<ScRiPt>` pass
  through untouched.
- **It is a single pass.** The filter removes matches from the input and never re-examines the
  result, so `<scr<script>ipt>` has its inner `<script>` deleted and the outer fragments join into
  `<script>` *after* filtering.
- **It only knows about one tag.** Script elements are not the only way to run JavaScript. Any
  element with an event handler works, and needs no `<script>` at all:

  ```html
  <img src=x onerror=alert(document.domain)>
  <svg onload=alert(document.domain)>
  <body onload=alert(document.domain)>
  ```

The third point is the one to carry away. A filter aimed at `<script>` is aimed at a *syntax*, but
XSS is about the browser's *capability* to execute; the browser offers dozens of routes to that
capability. See [[Generic-XSS-Payloads]] for the working catalogue.

### 6. Defeat the High filter

High swaps the literal for a regular expression:

```php
	// Get input
	$name = preg_replace( '/<(.*)s(.*)c(.*)r(.*)i(.*)p(.*)t/i', '', $_GET[ 'name' ] );
```

Read what it does: with the `i` modifier and `.*` between every letter, it strips any `<` followed
by the letters s-c-r-i-p-t in order, however they are interleaved. That genuinely closes the
step-5 tricks — case variation, character stuffing and nesting are all dead, since the pattern
tolerates arbitrary text between the letters.

It still does nothing about the third weakness. The filter is looking for the word "script"; the
attack does not need it:

```text
?name=<img src=x onerror=alert(document.domain)>
```

Two levels of increasingly clever filtering, defeated by the same payload, because both were built
on the assumption that XSS requires a script tag. This is the practical argument for encoding
output rather than sanitising input: encoding is defined by the *destination* context and covers
everything that could be interpreted there, while a filter can only cover what its author
remembered.

Note also that at Medium and High the string is built with interpolation —
`"<pre>Hello ${name}</pre>"` — rather than concatenation. The sink is identical; only the syntax
changed. Reviewers who grep for `. $_GET` will miss it, which is why
[[XSS-Vulnerable-Code-Analysis]] teaches sink-shape recognition rather than string matching.

## Expected Result

> [!success] Proof of exploitation
> The response body to `?name=<script>alert(document.domain)</script>` contains, verbatim,
> `<pre>Hello <script>alert(document.domain)</script></pre>` — the angle brackets, the tag name and
> the payload all present as literal markup rather than as `&lt;script&gt;`. Loading that URL in an
> authenticated browser session raises an alert showing the application's own origin, confirming the
> script executes with the victim's privileges on the target domain.

## Detection

| Source | Signal |
| --- | --- |
| Web server access log | Strong for the reflected case: the payload is in the query string and is fully logged, e.g. `name=%3Cscript%3Ealert%28document.domain%29%3C%2Fscript%3E`. Decode before matching — the raw log holds the percent-encoded form, and a rule written against the literal `<script>` will never fire. |
| WAF / reverse proxy | The natural enforcement point, but expect exactly the failure modes from steps 5 and 6: signatures aimed at `script` miss `onerror`, `onload`, and the long tail of event handlers. Treat WAF alerts as a signal of attempts, never as evidence of protection. |
| CSP violation reports | The highest-quality signal available, and DVWA has none configured. A `report-to`/`report-uri` endpoint tells you a script was *blocked*, with the blocked URI and the violating directive — an attack that was stopped and recorded, rather than inferred. |
| Application logs | Nothing by default. The application never sees an error; from its perspective it rendered a page successfully. |
| Victim-side telemetry | Reflected XSS delivered by link often shows up first as an unusual referrer or a burst of identical URLs across many users — the phishing distribution, not the payload. |

The structural point: reflected XSS is visible in request logs and invisible everywhere else, and
stored XSS inverts that. Do not reuse one detection strategy for both.

## Remediation

Encode on output, in the context where the value lands.

```php
// Correct for an HTML body context
$html .= '<pre>Hello ' . htmlspecialchars( $_GET['name'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' ) . '</pre>';
```

`htmlspecialchars()` converts `<`, `>`, `&`, `"` and `'` into entities, so the browser renders them
as text and never as markup. `ENT_QUOTES` matters because without it single quotes pass through,
which is exploitable the moment the same value is used inside a single-quoted attribute.
`ENT_SUBSTITUTE` prevents invalid UTF-8 from producing an empty string and silently dropping the
escaping. This is what DVWA's `impossible.php` does, alongside an anti-CSRF token.

In priority order:

1. **Context-appropriate output encoding, applied automatically.** Use a templating engine that
   escapes by default (Twig, Blade, Jinja2) so that safety is the default and unescaped output is
   the conspicuous exception. Hand-called escaping functions get forgotten exactly once.
2. **Match the encoding to the destination.** HTML body, attribute value, URL parameter, JavaScript
   string and CSS each need different treatment; HTML-encoding a value that lands inside a
   `<script>` block does not make it safe.
3. **Never build HTML by string concatenation** from request data — the pattern in this lab.
4. **Deploy a strict Content-Security-Policy** as defence in depth: nonce- or hash-based,
   `'strict-dynamic'`, no `unsafe-inline`. It would have blocked the step-3 payload even with the
   bug present. See [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]], and [[Content-Security-Policy-Bypass]] for how weak policies fail.
5. **Set `HttpOnly` on session cookies** so a successful payload cannot read them directly. It does
   not stop the attack — the script can still issue authenticated requests — but it removes the
   easiest escalation.
6. **Consider Trusted Types** for DOM-based sinks, which output encoding on the server cannot
   reach: [[Trusted-Types]].

Input filtering is deliberately absent from that list as a primary control. Steps 5 and 6 are the
argument.

## Cleanup

```bash
docker rm -f dvwa
rm -f /tmp/dvwa.jar
```

In the browser you used, clear cookies for `127.0.0.1` — a lingering DVWA session on a loopback
origin is shared with every other application you run on localhost, which is its own small
security problem.

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `docker: Bind for 127.0.0.1:8080 failed: port is already allocated` | Another service holds 8080 | Bind 8081 as shown; run the `ss -tlnp` check first |
| Redirected to `/login.php` | Missing or expired `PHPSESSID` | Re-run the setup block; for browser testing, log in in the browser too |
| Reflection shows `&lt;script&gt;` | Security level is not Low, or a proxy is encoding for you | Confirm `security=low` in the cookie jar |
| Payload reflected but no dialog | Your shell mangled the payload, or the browser session is not the one you tested with `curl` | Use `--data-urlencode`; open the exact URL in the logged-in browser window |
| Medium level strips the payload | You sent lowercase `<script>` | Vary case, nest the tag, or drop the script tag for an event handler |
| High level strips everything script-shaped | The regex tolerates interleaving | Use `<img src=x onerror=…>`; no `script` substring is required |

## References

- [DVWA — digininja/DVWA](https://github.com/digininja/DVWA) — upstream project and the per-level source quoted above.
- [OWASP Cross Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html) — the context-encoding rules used in remediation.
- [OWASP Web Security Testing Guide — Testing for Reflected Cross Site Scripting](https://owasp.org/www-project-web-security-testing-guide/) — the methodology this walkthrough follows.
- [CWE-79: Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html) — the weakness class.
- [PHP Manual — htmlspecialchars()](https://www.php.net/manual/en/function.htmlspecialchars.php) — flags and encoding argument behaviour.
- [MDN — Content Security Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy) — the defence-in-depth control DVWA omits.

## Related

- [[Cross-Site-Scripting(XSS)]] — the technique note this lab puts into practice.
- [[Generic-XSS-Payloads]] — the payload catalogue that defeats the Medium and High filters.
- [[DOM-Based-Cross-Site-Scripting]] — the variant where the sink is in the browser and the server never sees the payload.
- [[Blind-XSS]] — what to do when the reflection lands somewhere you cannot observe.
- [[XSS-Vulnerable-Code-Analysis]] — recognising this sink shape during source review.
- [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]] — the header that would have blocked the step-3 payload.
- [[Content-Security-Policy-Bypass]] — why a weak policy is not the defence it appears to be.
- [[Trusted-Types]] — the browser-side control for sinks that server-side encoding cannot reach.
- [[Same-Origin-Policy]] — what the executing script inherits, and therefore what the finding is worth.
- [[Lab-DVWA-CSRF]] — the DVWA form an XSS payload would drive to escalate this into account takeover.
