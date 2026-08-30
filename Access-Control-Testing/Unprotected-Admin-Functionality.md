# Unprotected Admin Functionality

The admin panel has no server-side check of any kind. The only thing that ever kept normal users out was that no link pointed at it — and `robots.txt` points at it.

> [!warning] Authorised use only
> An unauthenticated admin panel is live administrative access, and the lab's objective is to delete a user. On a real target, loading the panel is the finding; stop there. Exercising the functionality inside it is a destructive action requiring explicit written agreement on exactly what may be touched.

---

## Overview

This is the simplest failure in the module and, in the wild, one of the most common. There is no bypass to construct, no parameter to tamper with, no header to forge. The route exists, the handler runs for anyone, and the defence was that nobody knew the path.

The lab's twist is that the concealment mechanism is also the disclosure mechanism. `robots.txt` is a file whose entire purpose is to publish a list of paths the owner does not want visited — which makes it, for an attacker, a curated index of the interesting parts of the application:

```text
User-agent: *
Disallow: /administrator-panel
```

The developer wrote that line to keep the panel out of search results. It reads as a signpost.

Classification: vertical privilege escalation, OWASP **A01:2021**, [CWE-425](https://cwe.mitre.org/data/definitions/425.html) *Direct Request ('Forced Browsing')* with [CWE-862](https://cwe.mitre.org/data/definitions/862.html) *Missing Authorization* as the underlying defect.

---

## How It Works

### Nothing is enforcing anything

```php
// The whole vulnerability. There is no check to bypass because there is no check.
Route::get('/administrator-panel', function () {
    return view('admin.panel', ['users' => User::all()]);
});
```

The application's access control for this route is *the absence of a hyperlink*. That is a property of the HTML the server chose to render, not of the server's willingness to serve the route.

### Why the link's absence feels like security

The pattern arises from testing the application the way a user experiences it. Every path a developer clicks through as a normal user genuinely does exclude the admin panel, because the navigation does not offer it. The gap is only visible if you ask "what happens if someone requests this URL directly?" — and that question is not asked by clicking.

### `robots.txt` and its relatives

`robots.txt` is the lab's disclosure route, but it is one of a family. Every one of these is a place where an application enumerates its own hidden paths:

| Source | Why it leaks |
| --- | --- |
| `/robots.txt` | Explicitly lists paths the owner wants excluded from crawlers |
| `/sitemap.xml` | Enumerates routes, sometimes including internal ones |
| JavaScript bundles | Route tables in SPA frameworks list every path the app knows |
| Source maps (`.js.map`) | Reconstruct original source including route definitions |
| `.git/`, `.svn/`, backup files | Full source disclosure |
| HTML comments | `<!-- TODO: remove /administrator-panel before launch -->` |
| Error pages and stack traces | Reveal route and controller names |
| `Link`, `Location` headers, redirects | Reference paths the UI never shows |
| CI/CD and API documentation | Swagger/OpenAPI documents listing every endpoint |

---

## Finding It

**1. Fetch `robots.txt` first.** It costs one request and it is the highest-yield single file on most applications. Read every `Disallow` as a recommendation about where to look.

```bash
curl -sS https://target.example.com/robots.txt
```

**2. Pull the same list from the other self-disclosing sources.** `sitemap.xml`, JavaScript bundles, and any source maps. Extract path-like strings from the bundles:

```bash
curl -sS https://target.example.com/static/main.js \
| grep -oE '"/[a-zA-Z0-9._/-]{3,}"' | sort -u
```

**3. Request each candidate path unauthenticated, then as a low-privileged user.** Both matter — an unauthenticated `302` to login with an authenticated `200` is still a finding if the user is not an administrator.

```bash
while read -r p; do
  printf '%-32s ' "$p"
  curl -sS -o /dev/null -w 'anon=%{http_code} ' "https://target.example.com$p"
  curl -sS -o /dev/null -w 'user=%{http_code}\n' -H "Cookie: session=$LOW" "https://target.example.com$p"
done < candidates.txt
```

**4. Then brute-force the remainder.** Content discovery with a sensible wordlist covers the paths nothing disclosed. This is the *last* step, not the first — the disclosed paths are free and the wordlist is noisy.

**5. Look past the panel's index page.** The panel may redirect while its actions do not. Test `/administrator-panel/delete?username=x` directly even if the index is protected — that is where the two Unprotected-Admin labs meet [[URL-based-access-control-can-be-circumvented]].

---

## Exploitation

### Lab walkthrough — PortSwigger `unprotected-admin-functionality`

1. Open the lab and request `robots.txt`:

   ```http
   GET /robots.txt HTTP/1.1
   Host: target-lab.web-security-academy.net
   ```

2. The response names the panel:

   ```text
   User-agent: *
   Disallow: /administrator-panel
   ```

3. Request the path directly. No authentication, no session, no header:

   ```http
   GET /administrator-panel HTTP/1.1
   Host: target-lab.web-security-academy.net
   ```

4. The admin interface renders.
5. Delete the user `carlos` to solve the lab.

Lab: <https://portswigger.net/web-security/access-control/lab-unprotected-admin-functionality>

---

## Impact

- **Unauthenticated administrative access** — the most severe outcome in this module, because it requires no account at all.
- **Every function the panel exposes**: user management, data export, configuration.
- **Reachable by automated scanning.** Unlike the parameter-tampering flaws, this one is found by any commodity content-discovery tool, so exposure is not theoretical — opportunistic scanners find these continuously.
- **Indexable.** Ironically, panels "hidden" by `robots.txt` alone have historically been catalogued by third-party archives and search engines that ignore the directive.

---

## Detection

Unlike the rest of this module, this one *is* visible to conventional monitoring, because the reconnaissance that precedes it is noisy.

- **`robots.txt` fetched, followed by requests to its `Disallow` entries.** This two-request sequence from one source has almost no benign explanation — legitimate crawlers read the file in order to *avoid* those paths. It is the cleanest rule available and it fires before the panel is reached.
- **Requests to admin paths from unauthenticated sources.** A privileged route reached with no session at all is either the vulnerability or a misconfiguration. Alert on any `2xx` to an administrative path where the principal is anonymous.
- **Content-discovery signatures.** Bursts of `404`s across many paths from one source, with wordlist-shaped path names and a non-browser user agent. Standard scanning detection, and it catches step 4 of the methodology above.
- **Admin panel access from outside expected conditions** — unexpected networks, geographies, hours, or user agents. Administrative surfaces have small, predictable populations, which makes baselining them unusually effective.
- **Privileged actions with no corresponding authentication event.** A deletion recorded with no admin login preceding it is confirmation.

> [!note]
> **This is one of the few access-control failures a scanner does find.** Content discovery plus an unauthenticated request is exactly what commodity tooling does well, because it needs no notion of which records belong to whom. Run it against your own estate — the attacker already is.

---

## Remediation

### 1. Enforce authorisation on the route, server-side

The panel checks the principal's role on every request, including every action beneath it, not merely the index page. Deny by default so a route with no policy is unreachable rather than open.

### 2. Never use `robots.txt` as a security control

It is a crawler directive and a public file. Remove sensitive paths from it entirely — the correct fix is that the path is protected, at which point it does not matter whether it is listed.

### 3. Fail closed on unmapped routes

Assert in CI that every route under an administrative prefix has an explicit policy binding, and fail the build otherwise. This is what stops the next panel shipping unprotected.

### 4. Segment the administrative surface

Serve it from a separate host or path requiring network-level controls — VPN, mTLS, IP allowlisting — in addition to application authorisation. Defence in depth, not a substitute for (1).

### 5. Require step-up authentication for privileged actions

Re-authenticate, or require MFA, before destructive operations. This limits damage when access control fails rather than assuming it will not.

### 6. Scan your own application

Run content discovery against your estate as part of CI or a scheduled job, and treat any administrative path reachable unauthenticated as a build failure.

---

## References

- [PortSwigger Web Security Academy — Unprotected admin functionality](https://portswigger.net/web-security/access-control/lab-unprotected-admin-functionality)
- [OWASP WSTG — 4.5.1 Testing Directory Traversal / File Include and forced browsing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/)
- [OWASP Top 10 2021 — A01 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [CWE-425 — Direct Request ('Forced Browsing')](https://cwe.mitre.org/data/definitions/425.html)
- [CWE-862 — Missing Authorization](https://cwe.mitre.org/data/definitions/862.html)
- [RFC 9309 — Robots Exclusion Protocol](https://www.rfc-editor.org/rfc/rfc9309.html)

---

## Related

- [[Unprotected-Admin-Functionality-with-Unpredictable-URL]] — the same flaw where the path is obscure rather than published.
- [[URL-based-access-control-can-be-circumvented]] — where the path *is* checked, and the check is defeated.
- [[Referer-based-access-control]] — where the check exists but rests on a spoofable header.
- [[Method-based-access-control-can-be-circumvented]] — where the check exists but is bound to one verb.
- [[Access-Control-Vulnerabilities-in-Web-Applications]] — the parent model and the forced-browsing shape.
- [[User-role-controlled-by-request-parameter]] — the other route to the same admin panel.
