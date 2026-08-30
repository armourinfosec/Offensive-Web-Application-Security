# Browser Cache Weaknesses

A page can be perfectly authenticated and still leak, because the browser keeps a copy of what it rendered. **OWASP WSTG-ATHN-06, Testing for Browser Cache Weaknesses** (WSTG v4.2) asks two questions: does the application store sensitive information client-side that it shouldn't, and can that stored copy be read back without authorization — most commonly after the session that produced it has ended.

> [!warning] Authorized use only
> Testing this against a shared or public machine can leave real session artefacts on disk. Use a disposable browser profile or VM, and clear it when you finish.

---

## Overview

WSTG frames this as two related but distinct mechanisms that "share the same weakness of presenting previously displayed sensitive information":

- **Cache** — the browser's on-disk copy of response bodies, kept to avoid re-downloading unchanged content.
- **History** — the browser's record of previously rendered pages, surfaced through the **Back**/**Forward** buttons and the back/forward cache (bfcache).

Both can hand a second person — someone using the same machine after the first user logs out, or an attacker with filesystem access — content that only the authenticated session should have seen: addresses, payment card data, national ID numbers, account balances, or just the fact that a given user exists. Login is not even a precondition: WSTG's own example is a newsletter signup capturing an email address that then persists in cache with no authentication involved at all.

The two headers doing the real work here are `Cache-Control` and, for HTTP/1.0-era compatibility, `Pragma`. Getting their exact guarantees right — not the commonly repeated approximations — is the difference between a note that actually explains the finding and one that just tells someone to "set no-cache".

## How It Works

### `Cache-Control` — what each directive actually promises

Per [MDN's `Cache-Control` reference](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cache-Control) and RFC 9111, the directives answer three separate questions, and conflating them is the root cause of most real-world cache-leak bugs:

| Directive | Question it answers | Guarantee |
|---|---|---|
| `no-store` | May the response be written to storage at all? | The only directive that prevents persistence. "Any caches of any kind (private or shared) should not store this response." |
| `no-cache` | May a stored response be reused without revalidating? | Storage is still permitted — MDN is explicit: *"`no-cache` does not mean 'don't cache' ... it allows caches to store a response but requires them to revalidate it before reuse."* |
| `private` / `public` | Which cache tier may hold it? | `private` restricts storage to the browser's own cache, not shared/CDN caches. |

The practical consequence: **`no-cache` alone still leaves the response body written to the browser's cache directory.** For an authenticated page, that means the content sits on disk even though the browser will (usually) ask the server whether it is still fresh before showing it again. Only `no-store` keeps the body out of storage in the first place. This is the single most common misconfiguration behind this WSTG case — a page sent with `Cache-Control: no-cache` and nothing else, on the (wrong) assumption that "no-cache" means "don't cache."

### Why the Back button is its own problem, not just a caching problem

MDN attaches an explicit caveat to `no-cache`, `must-revalidate`, and `max-age` alike: *"The `no-cache` directive does not guarantee revalidation for history navigations — such as those made using the Back button. If the back/forward cache (bfcache) is used, the browser restores a snapshot of the page without revalidating."* Even without bfcache, the browser may still serve a cached response without revalidating on a history navigation, because the spec treats history navigation as restoring a snapshot of a session rather than issuing a new request.

That distinction matters for how you interpret a failed retest: if pressing **Back** after logout still shows the sensitive page, that is *not necessarily* a live network request bypassing your access control — it may be a pure client-side snapshot restore that never touched the server at all. Confirm which one it is (see Finding It, step 3) before writing the finding up as a broken auth check, because the fix is different: a revalidation-based directive cannot be relied on to blank a snapshot restore, and only `no-store` reliably prevents it.

### `Pragma: no-cache`

`Pragma` predates `Cache-Control` and exists for HTTP/1.0 compatibility. Per [MDN's `Pragma` reference](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Pragma), it is **deprecated**, and critically, its behavior as a *response* header is "not specified" by the HTTP spec — implementation-specific and unreliable. As a *request* header it is well-defined (equivalent to `Cache-Control: no-cache` when the client omits `Cache-Control`), but sending it from the server as a defensive measure is legacy belt-and-braces, not something to rely on. It is worth sending alongside `Cache-Control` for very old HTTP/1.0 intermediaries, but `Cache-Control` is the header that actually does the work in any client built after the mid-2000s.

## Finding It

### 1. The Back-button test

1. Log in and navigate to a page carrying sensitive data (account details, payment info, a document).
2. Log out.
3. Press **Back** in the browser.

If the sensitive page reappears, determine *which* mechanism produced it:

- **It re-renders from a client-side snapshot with no network activity** (check the Network panel — no request fired) → a bfcache/history-snapshot restore. `Cache-Control: no-store` is the fix; revalidation directives will not help.
- **A request was actually sent and the server returned 200 with the sensitive body** → this is a broken server-side access control, a more serious finding than a caching one, and belongs alongside your session/authorization testing rather than being written up purely as a cache issue.
- **A request was sent and the server returned 401/403/a redirect, but the browser still painted the old content** momentarily before updating → transient bfcache behavior, generally not exploitable beyond a brief flash.

WSTG notes the same diagnostic split: if old pages still render but *new* ones can't be reached, the retention issue is in history/cache, not in the authentication mechanism itself.

### 2. Response header review across the whole session

Walk every response in an authenticated session with an intercepting proxy and check that every page carrying sensitive content sends an explicit no-store instruction:

```bash
# untested — replace with your proxy's session export or a scripted walk of the app
curl -sS -D - -o /dev/null -b "session=<cookie>" https://target.example/account | tr -d '\r' \
  | grep -iE '^(cache-control|pragma|expires):'
```

Look specifically for pages with no `Cache-Control` header at all — silence is not "don't cache." MDN is explicit that a response without caching directives can be **heuristically cached** by the browser, so an absent header is not equivalent to a safe default.

### 3. Inspect what actually landed on disk

Where a sensitive page lacks proper directives, confirm the leak by finding the cached artifact itself rather than inferring it:

```bash
# Firefox, Linux
ls -la ~/.cache/mozilla/firefox/*.default*/cache2/entries/ 2>/dev/null
# Chrome/Chromium, Linux
ls -la ~/.cache/google-chrome/Default/Cache/ 2>/dev/null
```

On Windows, Internet Explorer/Edge legacy caches under `%LocalAppData%\Microsoft\Windows\INetCache\`. Locations vary by OS, browser, and version — treat these as starting points, not guaranteed paths, and prefer each browser's own cache-inspection UI (`about:cache` in Firefox, DevTools Application panel in Chrome) when available.

### 4. Start clean, and check mobile rendering separately

Begin the walk-through with a freshly cleared profile so you are not seeing artefacts from earlier testing. Mobile browsers and in-app webviews can apply different caching behavior than desktop; exercise the same flow with a mobile `User-Agent` or a device-emulation mode in the browser or proxy.

### 5. Gray-box variant

Identical methodology — the only difference is that valid credentials let you reach authenticated-only pages directly rather than needing to reach them incidentally, so you can be exhaustive about which authenticated routes you check rather than sampling what an unauthenticated crawl happens to surface.

## Impact

- **Local data exposure** on any shared, public, or later-repurposed device: a subsequent user of the same browser profile retrieves sensitive content without authenticating.
- **History/back-button exposure** even on a single-user device, if that device is later accessed by someone else (support staff, a forensic examiner, malware with filesystem access).
- **No authentication required to trigger** — the newsletter-signup example shows this applies to any client-side-retained sensitive data, not just post-login pages.
- Severity depends on data sensitivity and device sharing model; a shared kiosk or library terminal is far higher risk than a personally-owned, single-user laptop, but the header hygiene fix is identical either way.

## Detection

- **CI/build-time header assertion** on every route serving authenticated or personal data: fail the build if `Cache-Control: no-store` is missing.
- **Automated crawl diffing headers against a sensitivity list** — routes matching account/payment/document patterns without `no-store` are a drift signal worth alerting on, the same class of check used for [[Analyse-HTTP-Response-Security-Headers]].
- There is no server-side telemetry for a Back-button snapshot restore — it never reaches the server. This is a header-hygiene control to verify by testing, not something you can monitor for in production logs.

## Remediation

1. **Send `Cache-Control: no-store` on every response containing sensitive or authenticated content.** This is the only directive that prevents disk persistence and the only one that is robust against Back-button/bfcache restoration — `no-cache` and `must-revalidate` are not substitutes for it.

```http
Cache-Control: no-store
```

2. **Where HTTP/1.0 intermediaries are genuinely in scope, add the legacy headers alongside, not instead of, `Cache-Control`:**

```http
Cache-Control: no-store
Pragma: no-cache
Expires: 0
```

3. **Serve everything over HTTPS.** WSTG lists this as part of the Back-button remediation set, since it also closes the network-level exposure that compounds a caching weakness.
4. **Never rely on an omitted header as a safe default.** Be explicit on every route; heuristic caching can otherwise apply.
5. **For content that legitimately benefits from private caching** (a user's own avatar, not their bank statement), use `Cache-Control: private, no-cache` deliberately rather than by accident — this permits browser-only storage with revalidation, which is a real and reasonable design choice for non-sensitive personalized content, just not for the data this WSTG case is about.
6. **If it must be recalled from the browser after the fact** (a mis-issued header already shipped), note that there is no server-side mechanism to purge an already-cached response from a client. `Clear-Site-Data: cache` can clear a browser's stored responses for the site going forward, but the fix is prevention, not recall.

## References

- [OWASP WSTG v4.2 — 4.4.6 Testing for Browser Cache Weaknesses (WSTG-ATHN-06)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/06-Testing_for_Browser_Cache_Weaknesses)
- [MDN — Cache-Control](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cache-Control)
- [MDN — Pragma](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Pragma)
- [RFC 9111 — HTTP Caching](https://httpwg.org/specs/rfc9111.html)

## Related

- [[Testing-for-Vulnerable-Remember-Password]] — the note that first flagged this surface, kept short there because it belongs alongside the remember-me token rather than in full; see its "Adjacent surfaces" section
- [[Analyse-HTTP-Response-Security-Headers]] — the broader header-enumeration methodology this case's Finding It walk fits into
- [[Authentication-Testing]] — the module model this case belongs to
- [[Session-Management/Session-Management|Session Management]] — logout/invalidation testing that this case complements: logout should end both server-side state and any reason for the browser to still show the page
- [[Cookies]] — the related client-side storage surface for authentication artefacts
