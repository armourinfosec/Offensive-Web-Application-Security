# Unprotected Admin Functionality with Unpredictable URL

The same missing authorisation as the base lab, with the path obscured instead of published. The panel is at `/admin-oz0x01` rather than `/admin` — and the application's own JavaScript names it.

> [!warning] Authorised use only
> Discovering the path is passive and harmless; loading the panel is unauthenticated administrative access. On a real target the disclosure and the unprotected route together are the finding — report them rather than exercising the functionality behind them.

---

## Overview

This variant is to *paths* what [[User-ID-controlled-by-request-parameter-with-unpredictable-user-IDs|the GUID lab]] is to *identifiers*, and the lesson is identical in structure: unpredictability defeats guessing, and guessing was never the attacker's only option.

```text
/admin           → guessable. A wordlist finds it in seconds.
/admin-oz0x01    → unguessable. A wordlist will never find it.
                   The application tells you anyway.
```

The concealment works exactly as designed — and is worth nothing, because the application must reference the path somewhere in order to use it, and everything the browser needs, the attacker has.

Classification: vertical privilege escalation, [CWE-862](https://cwe.mitre.org/data/definitions/862.html) *Missing Authorization*, with the design error named by [CWE-656](https://cwe.mitre.org/data/definitions/656.html) *Reliance on Security Through Obscurity*.

---

## How It Works

### The path has to exist somewhere the client can reach

For an administrator's browser to navigate to the panel, something the browser downloaded must contain the path. That artefact is served to everyone:

```javascript
// Shipped in the main bundle, to every visitor, authenticated or not.
var isAdmin = false;
if (isAdmin) {
    var adminPanelTag = document.createElement('a');
    adminPanelTag.setAttribute('href', '/admin-oz0x01');
    adminPanelTag.innerText = 'Admin panel';
    topLinksTag.append(adminPanelTag);
}
```

Note what this code does: it evaluates `isAdmin` **in the browser** and only then decides whether to render the link. The path is present in the file regardless of the answer. The conditional hides the *link* from non-administrators; it cannot hide the *string* from anyone who opens the file.

This is [CWE-602](https://cwe.mitre.org/data/definitions/602.html), *Client-Side Enforcement of Server-Side Security*, and it is the mechanism that makes obscurity fail here rather than merely being weak.

### Why obscurity keeps getting chosen

It appears to work under exactly the testing most teams do. A content-discovery scan against `/admin`, `/administrator`, `/backend` returns nothing, and the team concludes the surface is not exposed. The scan measured the wrong property — it tested whether the path was *predictable*, not whether it was *protected*.

### Where obscured paths leak

| Source | What gives it away |
| --- | --- |
| JavaScript bundles | Route tables, conditional link construction, fetch targets |
| Source maps | Original source with route definitions intact |
| HTML comments | Left in during development |
| `robots.txt` / `sitemap.xml` | The base lab's route, and still common here |
| Referer headers | An administrator browsing from the panel to a third-party resource leaks the path in `Referer` — including to analytics and CDNs |
| Browser history / bookmarks sync | On a shared or compromised endpoint |
| Error pages and stack traces | Controller and route names |
| Public archives and scan datasets | Once requested by anything that publishes its crawl data |

The `Referer` leak deserves emphasis: an obscure admin path is disclosed to every external resource an administrator's browser touches while on that page. Obscurity does not survive normal use.

---

## Finding It

**1. Download and read the JavaScript.** This is the step that solves it. Pull every script the application serves and grep for path-shaped strings:

```bash
curl -sS https://target.example.com/ \
| grep -oE 'src="[^"]+\.js"' | cut -d'"' -f2 | sort -u > scripts.txt

while read -r s; do curl -sS "https://target.example.com$s"; done < scripts.txt \
| grep -oE '"/[a-zA-Z0-9._/-]{3,}"' | sort -u
```

Anything resembling an administrative route is a candidate, however odd the suffix.

**2. Look for client-side role logic specifically.** Grep the bundles for `isAdmin`, `role`, `admin`, `permission`. A front-end conditional gating a link is a reliable indicator that the path behind it is both interesting and, frequently, unprotected — the same misunderstanding produced both.

**3. Fetch source maps if present.** A `//# sourceMappingURL=` comment leads to the original source, which is far more readable than the bundle.

**4. Check `robots.txt`, `sitemap.xml`, HTML comments** and any API documentation, exactly as in the base lab.

**5. Request the candidate directly, unauthenticated and as a low-privileged user.**

```bash
curl -sS -o /dev/null -w 'anon=%{http_code}\n' https://target.example.com/admin-oz0x01
```

**6. Report the obscurity as part of the finding.** "The admin panel has no authorisation check" is the vulnerability; "and its location is disclosed in `/static/main.js`" is what makes it immediately exploitable. Both belong in the write-up, because a team that fixes only the disclosure will believe they have fixed the vulnerability.

---

## Exploitation

### Lab walkthrough — PortSwigger `unprotected-admin-functionality-with-unpredictable-url`

1. Browse the lab's front page as an ordinary visitor.
2. View source, or open the JavaScript the page loads. Near the top-links logic:

   ```javascript
   var isAdmin = false;
   if (isAdmin) {
       var adminPanelTag = document.createElement('a');
       adminPanelTag.setAttribute('href', '/admin-oz0x01');
       ...
   }
   ```

   The path is in the file even though `isAdmin` is `false`.

3. Request it directly:

   ```http
   GET /admin-oz0x01 HTTP/1.1
   Host: target-lab.web-security-academy.net
   ```

4. The admin panel renders with no authentication.
5. Delete `carlos` to solve the lab.

Lab: <https://portswigger.net/web-security/access-control/lab-unprotected-admin-functionality-with-unpredictable-url>

> [!tip]
> The path suffix differs per lab instance — read it from your own instance's JavaScript rather than copying one from a walkthrough. That is also the transferable habit: the disclosure source, not the value, is what you are learning to find.

---

## Impact

Identical in kind to [[Unprotected-Admin-Functionality]] — unauthenticated administrative access — with two differences worth reporting:

- **Slower opportunistic discovery.** Commodity scanners will not find this path, so exposure is less likely to be found by drive-by scanning. This is a real reduction in risk and the only benefit obscurity provides.
- **Longer undetected dwell.** For the same reason, once found by a targeted attacker, the flaw is less likely to have been discovered and reported by anyone else first, so it tends to persist longer.

The severity is unchanged. Obscurity shifts *who* finds it and *when*, not *what they can do*.

---

## Detection

The reconnaissance here is quieter than the base lab's — no `404` bursts, because nothing is being brute-forced — so the useful signals sit later in the sequence.

- **Requests to the admin path from unauthenticated or unprivileged principals.** With no enumeration to detect, this becomes the primary rule. The path is known to you, its legitimate user population is small, and anything outside that set is anomalous.
- **Bundle-mining behaviour.** A client fetching every JavaScript asset and every source map, with a non-browser user agent and no accompanying page loads, is reading your application rather than using it. Serving `.js.map` in production is itself worth alerting on.
- **First-ever access to a rarely-requested path.** An obscure admin route has a stable, tiny request population. A request from a new source, network or user agent stands out sharply against that baseline — more so than for a public path.
- **`Referer` egress containing the admin path.** Outbound requests to third parties carrying the obscure path in `Referer` show the obscurity leaking in normal operation. Set `Referrer-Policy: no-referrer` on the panel and treat any occurrence as evidence the concealment was never durable.
- **Privileged actions with no preceding authentication event**, as in the base lab — the authoritative, late confirmation.

> [!note]
> **The blind spot.** Content-discovery detection, which is what catches the base lab, produces nothing here. If your only rule for forced browsing is "many `404`s from one source", this variant is invisible to you.

---

## Remediation

### 1. Authorise the route — obscurity is not the control

Every request to the panel and to every action beneath it verifies the principal's role server-side. This is the fix; everything else is layering.

### 2. Keep the unpredictable path if you like, but do not count it

A non-obvious path genuinely reduces opportunistic discovery. Retain it as defence in depth after (1) is in place, and never as a substitute for it.

### 3. Remove server-side decisions from client-side code

`if (isAdmin)` in a bundle is the defect that disclosed the path. The server decides what a user may see and renders accordingly; the client should not hold a role flag or the routes gated behind one.

### 4. Do not ship source maps to production

Or restrict them to authenticated internal access. They convert an obfuscated bundle back into readable source, routes included.

### 5. Set a strict referrer policy on administrative pages

`Referrer-Policy: no-referrer` prevents the path leaking to third parties during ordinary administrative use.

### 6. Segment and step up

Network-level controls in front of the administrative surface, and re-authentication before destructive actions — the same layering as the base lab.

---

## References

- [PortSwigger Web Security Academy — Unprotected admin functionality with unpredictable URL](https://portswigger.net/web-security/access-control/lab-unprotected-admin-functionality-with-unpredictable-url)
- [OWASP Top 10 2021 — A01 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [OWASP Cheat Sheet — Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [CWE-862 — Missing Authorization](https://cwe.mitre.org/data/definitions/862.html)
- [CWE-656 — Reliance on Security Through Obscurity](https://cwe.mitre.org/data/definitions/656.html)
- [CWE-602 — Client-Side Enforcement of Server-Side Security](https://cwe.mitre.org/data/definitions/602.html)
- [MDN — `Referrer-Policy`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy)

---

## Related

- [[Unprotected-Admin-Functionality]] — the base case, where the path is published in `robots.txt`.
- [[User-ID-controlled-by-request-parameter-with-unpredictable-user-IDs]] — the same obscurity fallacy applied to identifiers rather than paths.
- [[URL-based-access-control-can-be-circumvented]] — where a path check exists and is defeated.
- [[User-role-controlled-by-request-parameter]] — the client-side role flag, here the disclosure mechanism.
- [[Access-Control-Vulnerabilities-in-Web-Applications]] — the parent model and why obscurity is not a control.
