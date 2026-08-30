# HSTS

HTTP Strict Transport Security is a response header that tells a browser to refuse plaintext HTTP to a host for a stated period, converting every future `http://` navigation into `https://` inside the browser before a packet leaves the machine.

> [!warning] Authorized use only
> The stripping, downgrade, and cookie-injection demonstrations below manipulate a victim's traffic. Run them only against hosts you own or that are named in a signed engagement scope, on a network you control, inside the agreed window. Intercepting someone else's traffic to prove a missing header is a crime in most jurisdictions and is never proportionate to the finding.

---

## Overview

HSTS is specified in **IETF [RFC 6797](https://datatracker.ietf.org/doc/html/rfc6797)**. It exists to close one specific hole: the *first* request. A user who types `example.com`, clicks a bookmark saved as `http://`, or follows an old link issues a plaintext request. That request contains cookies if they lack the `Secure` attribute, and — more importantly — it hands an on-path attacker a response they can rewrite. The classic tool for exploiting that window is SSL stripping: the attacker answers the plaintext request themselves, serves an HTTP mirror of the site, and speaks HTTPS to the real origin. The redirect the server *would* have sent never reaches the browser.

HSTS removes the window by making the browser remember, per host, that plaintext is forbidden. Once the policy is stored, the browser performs an **internal redirect** to `https://` — no request is emitted over port 80 at all, so there is nothing for an on-path attacker to answer.

The header is unusually easy to get almost-right and still useless, which is why it deserves its own note rather than a line in a checklist:

| Deployment | Scanner verdict | Actual protection |
| --- | --- | --- |
| `max-age=31536000; includeSubDomains; preload` + on the preload list | Pass | Full, including first visit |
| `max-age=31536000; includeSubDomains` | Pass | Full **after** one successful HTTPS visit |
| `max-age=300` | Pass | Lapses between sessions; effectively none |
| Header sent only on the `http://` → `https://` **redirect** | Pass on a naive scan | **None** — browsers ignore HSTS over HTTP |
| Header on `www.example.com` only, app also served at `example.com` | Pass | None for the apex |

MDN records the feature as **Baseline Widely available**, "available across browsers since July 2015", so browser support is not a live consideration; deployment quality is.

---

## How It Works

### Header syntax

```http
HTTP/2 200
strict-transport-security: max-age=63072000; includeSubDomains; preload
```

| Directive | MDN definition | Tester's reading |
| --- | --- | --- |
| `max-age=<expire-time>` | "The time, in seconds, that the browser should remember that a host is only to be accessed using HTTPS." | The only mandatory directive. Read the number, not the presence. Refreshed on every HTTPS response, so an active user's policy never expires. |
| `includeSubDomains` | "the HSTS policy applies to all subdomains of the host's domain as well" | Extends the rule to hosts you have not enumerated — including ones the client forgot about. |
| `preload` | "When using `preload`, the `max-age` directive must be at least `31536000` (1 year), and the `includeSubDomains` directive must be present." | A marker requesting inclusion in the browser-vendor preload list. The directive alone does nothing; the site must be submitted and accepted. |

### The three rules that decide whether it does anything

1. **HTTPS only.** MDN: *"The host must send the `Strict-Transport-Security` header over HTTPS only, not insecure HTTP. Browsers ignore the header if sent over HTTP to prevent a manipulator in the middle (MITM) from altering the header to expire prematurely or adding it for a host that doesn't support HTTPS."* This is correct design and the single biggest source of false readings in testing: the 301 that redirects `http://` to `https://` must not be the response you grade.

2. **No IP addresses.** MDN: *"An IP address cannot be an HSTS host."* Every lab exercise on `http://192.0.2.30` will show HSTS having no effect whatsoever. That is not a bug in your lab.

3. **The policy is stored per host, keyed on the exact hostname**, unless `includeSubDomains` widens it. `example.com` and `www.example.com` are two separate HSTS hosts.

### Preloading

The preload list is a set of hostnames compiled into the browser binary, so the HTTPS-only rule applies before the browser has ever contacted the site. Submission requirements from <https://hstspreload.org/>:

- "Serve a valid **certificate**."
- "**Redirect** from HTTP to HTTPS on the same host, if you are listening on port 80."
- "Serve all **subdomains** over HTTPS. In particular, you must support HTTPS for the `www` subdomain if a DNS record for that subdomain exists."
- Serve an HSTS header on the base domain where "The `max-age` must be at least `31536000` seconds (1 year)", "The `includeSubDomains` directive must be specified" and "The `preload` directive must be specified."

Two facts worth carrying into a client conversation. First, MDN is explicit that the list is *not* a standard: *"While the service is hosted by Google, all browsers are using this preload list. However, it is not part of the HSTS specification and should not be treated as official."* Second, hstspreload.org warns that "inclusion in the preload list cannot easily be undone" and that removal "takes months for a change to reach users with a Chrome update." Preloading is a one-way door; recommend it with the client's written sign-off, never as an unqualified "best practice" bullet.

---

## Finding It

### Grade the application response, not the redirect

`-D -` prints the headers of **every** hop, so you can see exactly which response carries the policy.

```bash
curl -sS -L -D - -o /dev/null http://github.com/ \
  | tr -d '\r' | grep -iE '^(HTTP/|location:|strict-transport)'
```

Real output:

```text
HTTP/1.1 301 Moved Permanently
Location: https://github.com/
HTTP/2 200
strict-transport-security: max-age=31536000; includeSubdomains; preload
```

The 301 carries no HSTS — correct, because it is served over plaintext and would be ignored anyway. A scanner that stops at the first response reports HSTS missing on a correctly configured host. A scanner that greps the whole `-L` transcript reports HSTS present on a host that sends it *only* on the redirect, which is the dangerous direction of the same error. Attribute the header to a hop deliberately.

### Read the value

```bash
curl -sS -D - -o /dev/null https://developer.mozilla.org/en-US/ \
  | tr -d '\r' | grep -i '^strict-transport'
```

```text
strict-transport-security: max-age=63072000
```

Two years, no `includeSubDomains`, no `preload`. Present and effective for that hostname, but subdomains are on their own. Compare with a preload-eligible deployment:

```bash
curl -sS -D - -o /dev/null https://www.cloudflare.com/ \
  | tr -d '\r' | grep -i '^strict-transport'
```

```text
strict-transport-security: max-age=31536000; includeSubDomains
```

A one-liner that turns the header into a pass/fail on the value rather than the name:

```bash
#!/usr/bin/env bash
# hsts.sh <https-url> — grade the HSTS policy on the final response
v=$(curl -sS -L -D - -o /dev/null -m 15 "$1" | tr -d '\r' \
    | grep -i '^strict-transport-security:' | tail -1 | cut -d: -f2- | tr -d ' ')
[ -z "$v" ] && { echo "[-] HSTS absent"; exit 1; }
age=$(printf '%s' "$v" | grep -oiE 'max-age=[0-9]+' | cut -d= -f2)
echo "[*] policy: $v"
[ "${age:-0}" -lt 31536000 ] && echo "[!] max-age ${age}s is under one year"
printf '%s' "$v" | grep -qi includesubdomains || echo "[!] includeSubDomains absent"
printf '%s' "$v" | grep -qi preload            || echo "[*] not requesting preload"
```

### Check whether the browser actually holds the policy

Chromium exposes its HSTS store at `chrome://net-internals/#hsts`. Enter a hostname under **Query HSTS/PKP domain** and the page reports whether a dynamic entry exists, its expiry, and whether `includeSubDomains` is set — the definitive answer to "did the header take effect", far better than re-reading the header. The same page has a **Delete domain security policies** control, which is how you reset a lab between runs. Firefox stores dynamic HSTS state in `SiteSecurityServiceState.txt` in the profile directory.

### Enumerate the whole name space

`includeSubDomains` is worthless if the app lives on an apex you never tested, and dangerous if a subdomain still needs plaintext. Grade every host you found in recon, not one:

```bash
while read -r h; do printf '%-40s ' "$h"; \
  curl -sS -L -D - -o /dev/null -m 10 "https://$h/" 2>/dev/null \
  | tr -d '\r' | grep -i '^strict-transport-security:' | tail -1 || echo MISSING; \
done < hosts.txt
```

For bulk work, `httpx` returns the value in JSON. `-fr` is required or you grade the redirect:

```bash
httpx -l hosts.txt -silent -json -irh -fr -duc \
  | jq -r '[.url, (.header.strict_transport_security // "MISSING")] | @tsv'
```

### Preload-list status

Check the current list membership at <https://hstspreload.org/> by entering the domain. A domain carrying the `preload` directive but *not* on the list has requested nothing — the directive is inert until submission is accepted. Reporting "preload configured" on the strength of the directive alone is a common mistake.

---

## Exploitation

The finding is never "the header is missing". It is "here is the request an attacker answers".

### The trust-on-first-use gap

Without preloading, the browser learns the policy only from a successful HTTPS response. Every one of these is an unprotected first request:

- A fresh browser profile, a new device, a guest session, or a private-browsing window.
- A user typing `example.com` with no scheme after `max-age` has lapsed.
- A subdomain never visited, where the parent did not send `includeSubDomains`.
- Any client that is not a browser — a mobile app's HTTP library, a webhook consumer, `curl` in a cron job. **HSTS is a browser-state mechanism and protects nothing else.**

### Lab: stripping the header on the wire

An on-path attacker's first move against a non-preloaded host is to make sure the policy is never learned. This is a two-line demonstration with `mitmproxy` (12.2.3 here), whose `--modify-headers` flag removes a header when given an empty value.

Origin under test, serving a policy:

```python
# srv.py — lab origin that sets HSTS
import http.server, socketserver

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = b"<h1>lab</h1>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def log_message(self, *a):
        pass

socketserver.TCPServer(("127.0.0.1", 8199), H).serve_forever()
```

```bash
python3 srv.py &
mitmdump -q -p 8198 -H '/~s/strict-transport-security/' &
```

Direct request — the policy is present:

```bash
curl -sS -D - -o /dev/null http://127.0.0.1:8199/ | tr -d '\r'
```

```text
HTTP/1.0 200 OK
Server: BaseHTTP/0.6 Python/3.13.14
Date: Thu, 20 Aug 2026 15:27:33 GMT
Content-Type: text/html
Strict-Transport-Security: max-age=31536000; includeSubDomains
Content-Length: 12
```

Through the interceptor — the policy is gone, and the browser never records it:

```bash
curl -sS -x http://127.0.0.1:8198 -D - -o /dev/null http://127.0.0.1:8199/ | tr -d '\r'
```

```text
HTTP/1.0 200 OK
Server: BaseHTTP/0.6 Python/3.13.14
Date: Thu, 20 Aug 2026 15:27:43 GMT
Content-Type: text/html
Content-Length: 12
```

The `~s` filter restricts the rule to responses; the trailing empty value is what deletes the header. Against a preloaded host this changes nothing, which is precisely the point of the demonstration: run it twice, once against a preloaded name and once against a dynamic-only one, and the client sees the difference in one screen.

### Related-domain cookie injection

`includeSubDomains` is not only about the target's own pages. Cookies are scoped by *domain*, not origin, and a cookie set by `legacy.example.com` over plaintext is sent to `https://app.example.com`. If the parent policy omits `includeSubDomains`, an attacker who can answer plaintext requests for any sibling host can write cookies into the target's namespace — session fixation, forced-logout, or CSRF-token overwrite depending on what the application reads. See [[Session-Fixation]] and [[Cookie-Attributes]] for what to do with that primitive. This is the concrete reason `includeSubDomains` matters, and it is a much stronger argument to a client than "the scanner wants it".

### Expiring the policy with the clock

Because the stored policy is `max-age` seconds from when it was recorded, moving the client's clock forward past the expiry discards it. Jose Selvi demonstrated exactly this at **Black Hat Europe 2014** in *Bypassing HTTP Strict Transport Security*, using a rogue NTP server (his `Delorean` tool) to push the victim's clock into the future and then SSL-stripping the now-unprotected host. Treat this as an argument for a *long* `max-age` combined with preloading rather than as a reliable modern attack — current desktop operating systems bound how far a single time correction may move the clock, and preloaded entries are not stored with an expiry at all. If you include it in a report, cite it as the reason preloading is qualitatively different from a long `max-age`, not as a step you executed.

### What HSTS does not do

Do not overstate it. HSTS does not authenticate the certificate — it forces HTTPS, and a client that trusts an attacker-installed root still gets intercepted. That is what certificate pinning addressed, and `Public-Key-Pins` is dead: it was removed from Chrome and is no longer a control to recommend. HSTS also does not help a user who reaches the site through a lookalike domain, and it does not protect non-browser clients at all.

---

## Impact

| Scenario | What an attacker gains | Typical severity |
| --- | --- | --- |
| No HSTS, on-path attacker, session cookie lacks `Secure` | Session cookie captured on the first plaintext request — full account takeover | High |
| No HSTS, on-path attacker, credentials submitted to a stripped login form | Credential theft, then persistent access | High |
| HSTS present but `max-age` measured in minutes | Protection lapses between sessions; equivalent to absent for an occasional user | Medium |
| Header sent only on the HTTP→HTTPS redirect | Ignored by every browser; equivalent to absent | Medium |
| `includeSubDomains` absent, plaintext sibling host reachable | Cookie injection into the target's domain — fixation, CSRF-token overwrite | Medium |
| No preloading on a site with sensitive first-visit flows (SSO landing, payment redirect) | One-request stripping window per new device | Medium |
| Missing on an API-only host with no browser clients | No practical browser impact; transport still needs enforcing server-side | Low / informational |
| Missing on a static, unauthenticated marketing site over HTTPS | Hardening gap only | Informational |

Grade this finding by **what travels in that first plaintext request**. On a host where the answer is "nothing — the user has no session and submits nothing", it is informational, and saying so builds credibility for the cases where it is not. See [[Informational-Only-Issues]].

---

## Detection

What a defender can see, and how to verify the control is actually working from the inside.

- **Plaintext hits on port 80.** After HSTS is deployed and warm, requests from returning browser clients to `http://` should fall sharply, because the browser stops emitting them. A flat port-80 volume from browser user agents after a deployment means the policy is not being recorded — usually because it is only being set on the redirect. Plot the ratio; it is the cheapest possible verification that the header took effect in the field.
- **Assert on the value in CI.** Presence checks pass on `max-age=1`. Fail the pipeline on anything under a year, on a missing `includeSubDomains` where policy requires it, and on the header appearing on a plaintext response (which indicates a misconfigured redirect tier).
- **Sample more than `/`.** Query the header on an authenticated route, an API route, a 404, and a static asset. Header coverage is inconsistent whenever it is applied in application code; see the nginx inheritance trap in [[Analyse-HTTP-Response-Security-Headers]].
- **Watch for edge/origin drift.** Compare what the application emits with what the public edge emits. A CDN adding HSTS the origin does not set is fine until someone bypasses the CDN; a CDN *stripping* it is a live regression.
- **Certificate-transparency and DNS monitoring for subdomains.** `includeSubDomains` breaks any host that still needs plaintext, so newly created subdomains are the failure mode. A CT-log feed of newly issued certificates for the domain is the practical way to notice a new host before its owner discovers HTTPS is now mandatory.
- **Preload-list membership as a monitored asset.** Removal takes months to reach users. Alert if the site stops sending a preload-eligible header, because that is the state that leads to an automatic removal request.

---

## Remediation

1. **Redirect port 80 to HTTPS on the same host, then set the header on the HTTPS response.** The redirect must not carry HSTS (it will be ignored) and must not be a cross-host redirect if preloading is intended.
2. **Set `max-age` to at least `31536000` (one year).** Shorter values are a rollback plan, not a policy; if you need a rollback plan, use a short value *deliberately during rollout* and raise it on a scheduled date.
3. **Stage `includeSubDomains`.** Inventory every subdomain first — internal tools, ACME challenge hosts, legacy redirect hosts, vendor-hosted names. Enabling it on a domain with a plaintext-only subdomain takes that subdomain offline for every user who has visited the parent.
4. **Treat `preload` as a change requiring client sign-off.** It is effectively irreversible on a human timescale. Submit only after `includeSubDomains` has been running without incident.
5. **Set `Secure` on every cookie regardless.** HSTS is browser state and can be absent, expired, or irrelevant (non-browser client). The `Secure` attribute is enforced by the cookie mechanism itself. See [[Cookie-Attributes]].
6. **Apply centrally at the edge or in one middleware**, with `always` on Apache and on every `add_header` in nginx, so error responses and static routes are covered.

```apache
# Apache — `always` so 4xx/5xx responses carry the policy too
<VirtualHost *:443>
    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
</VirtualHost>

<VirtualHost *:80>
    # Same host, permanent, HTTPS — required for preload eligibility.
    Redirect permanent / https://example.com/
</VirtualHost>
```

```nginx
server {
    listen 80;
    server_name example.com;
    return 301 https://$host$request_uri;   # same host, no HSTS here
}

server {
    listen 443 ssl;
    server_name example.com;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    # NOTE: any nested location{} block that declares its own add_header
    # discards every add_header inherited from here. Repeat it or use a
    # module that appends rather than replaces.
}
```

```php
<?php
// Emit only over HTTPS — a plaintext response carrying this header is ignored
// by browsers and signals a broken redirect tier to anyone testing.
if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
    header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
}
```

7. **Do not recommend `Public-Key-Pins`.** It was removed from Chrome and is not a current control. Certificate Transparency monitoring and CAA records are the modern answers to the mis-issuance problem it tried to solve.

---

## References

- [IETF RFC 6797 — HTTP Strict Transport Security (HSTS)](https://datatracker.ietf.org/doc/html/rfc6797)
- [MDN — Strict-Transport-Security](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security)
- [HSTS preload list — submission requirements](https://hstspreload.org/)
- [OWASP Cheat Sheet Series — HTTP Strict Transport Security](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html)
- [Jose Selvi — *Bypassing HTTP Strict Transport Security*, Black Hat Europe 2014 (whitepaper)](https://blackhat.com/docs/eu-14/materials/eu-14-Selvi-Bypassing-HTTP-Strict-Transport-Security-wp.pdf)
- [mitmproxy documentation — modify_headers](https://docs.mitmproxy.org/stable/)
- [curl manual](https://curl.se/docs/manpage.html)

---

## Related

- [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] — the sub-module hub that indexes every header note.
- [[Analyse-HTTP-Response-Security-Headers]] — the tooling workflow for enumerating headers across routes and hosts.
- [[Cookie-Attributes]] — `Secure` is the cookie-side control that does not depend on browser state.
- [[Session-Fixation]] — what a related-domain cookie injection becomes when `includeSubDomains` is absent.
- [[Testing-for-Credentials-Transported-over-an-Encrypted-Channel]] — the transport-security test HSTS supports.
- [[Cryptographic-Vulnerabilities]] — the TLS configuration underneath the policy.
- [[Cache-Control-for-Sensitive-Responses]] — the other header whose absence is only exploitable in a specific position.
- [[Misconfiguration-Vulnerabilities]] — where transport findings sit in the wider configuration review.
- [[Informational-Only-Issues]] — grading a missing-header finding honestly.
