# Unvalidated Redirects and Forwards

This sub-area covers open redirection — an application sending users to a destination taken from user-controlled input — the difference between a redirect and a forward, the graded series of PHP validation attempts that each still fail, and the bypass reference that defeats them.

> [!info] Sub-area of a module
> Part of **[[Client-Side-Attacks/Readme|Client-Side Attacks]]** in the Advanced Web Application Security Testing course.

## Overview

An open redirect is one of the cheapest vulnerabilities to find and one of the easiest to under-rate. On its own the impact is phishing: the victim receives a link on the organisation's real domain, with the real certificate, and lands somewhere else entirely. The trust that makes the link click-worthy belongs to the victim's relationship with the legitimate domain, and the vulnerability launders it. But the more interesting impact is chaining — an open redirect on a registered OAuth `redirect_uri`, a SAML `RelayState`, or a "return to" parameter after login is a route to authorisation-code and token theft, and a redirect that a server-side fetcher follows is a standard SSRF filter bypass.

[[Unvalidated-Redirects-and-Forwards]] is the hub note for the class. It separates the two bugs the name conflates — a *redirect* sends the browser somewhere else with a 3xx and a `Location` header, while a *forward* serves a different internal resource under the same URL, which makes it an access-control problem rather than a phishing one — then maps where the destination parameter actually lives (login and logout flows, post-action returns, OAuth callbacks, tracking wrappers), the three places the redirect can be performed (`Location` header, `<meta http-equiv="refresh">`, and client-side assignment to `location`, only the first of which appears in proxy history), a realistic impact table, a detection workflow built on `gau`, `katana`, `arjun`, `curl -i`, and `qsreplace` piped into `httpx`, and a remediation section that lands on parsed-host allow-listing and indirect token-to-URL mapping.

[[Unvalidated-Redirects]] is where the code-level learning is. It is a nine-step graded PHP series (`redirect.php` through `redirect-9.php`), built to be read in order because each file adds one more defensive idea and each idea is then shown to be insufficient. It starts with a bare `header('Location: '.$_GET["url"])`, moves through URL-decoding variants, then to hash-based integrity checks — a plain hash, a salted hash, then double MD5 — each of which protects the *integrity* of the URL without ever validating the *destination*, so an attacker who knows the scheme simply computes a valid hash for their own URL. It ends with regex-based prefix validation, including a version that checks the URL starts with the trusted host and additionally blocks `@` to stop userinfo tricks — and is still defeated by `https://www.trusted.com.attacker.com`, because a prefix match on a hostname is not a hostname match. That progression is the single most valuable thing in this sub-area: it teaches why the only reliable design is an allowlist compared against the *parsed* host, not a string check.

[[Open-Redirect-Payload]] is a large bypass reference — roughly 32 KB of URL variants — covering userinfo (`@`) tricks, look-alike and appended subdomains, scheme confusion, `javascript:` pseudo-protocol, single and double URL encoding, encoded whitespace and newlines, fragments, backslashes, multiple and encoded slashes, protocol-relative `//` forms, and nested redirect chains. It is a raw dump rather than a teaching note: use it as a checklist to work through systematically against a filter you have already read, not as something to paste wholesale at a target.

> [!tip] The exploitation half lives one level up
> [[Open-Redirect-Exploitation]] sits at the module root rather than in this folder, and it is the note that makes the severity argument: six worked chains (OAuth `redirect_uri` code theft, SSRF allow-list bypass, `SameSite` cookie bypass, credential phishing from the trusted origin, token leakage via `Referer`, and scheme escalation into script execution), plus a verified cross-parser comparison showing which bypass family defeats which kind of validator. Read this sub-area for the mechanism and the code review; read that note before writing the finding up.

## Learning Objectives

By the end of this sub-area you will be able to:

- Distinguish a redirect from a forward, and explain why the second is an access-control finding rather than a phishing one.
- Find redirect parameters reliably by name and by behaviour, including the ones that only appear in login, logout, and post-action flows.
- Determine which of the three redirect mechanisms an application uses, and recognise that a client-side redirect from a fragment never reaches the server and so will not appear in proxy history at all.
- Confirm an open redirect from the raw response — the 3xx status and the `Location` header — rather than from what the browser appears to do.
- Read a redirect validation routine and name its specific weakness: no validation, integrity-only hashing, substring matching, prefix matching, or blacklisted characters.
- Explain why hashing the URL protects tampering but not destination, and why that is the wrong control for this class.
- Work a bypass checklist methodically: userinfo `@`, appended and look-alike subdomains, protocol-relative `//`, backslash variants, single and double encoding, encoded whitespace and CRLF, fragments, and nested redirect chains.
- Recognise the `javascript:` pseudo-protocol case, where an open redirect escalates directly into script execution in the target origin.
- Describe the chained impact — phishing, OAuth authorisation-code theft, SAML `RelayState` abuse, `SameSite` bypass, and SSRF allowlist bypass — so the finding is triaged at its real severity.
- Specify a remediation that works: a server-side allowlist compared against the parsed host, or an indirect token-to-URL mapping, with a fallback to a safe default.

## Topics Covered

This sub-area contains **3 notes**.

| Note | Topic |
| --- | --- |
| [[Unvalidated-Redirects-and-Forwards]] | The hub note: redirect versus forward as two distinct bugs, where the destination parameter lives across login/logout/post-action/OAuth/tracking flows, the three ways a redirect is performed (`Location` header, `<meta http-equiv="refresh">`, client-side `location` assignment) and why only the first shows in proxy history, an impact table, a detection workflow using `gau`, `katana`, `arjun`, `curl -i` without `-L`, and `qsreplace` piped into `httpx`, plus remediation via parsed-host allow-listing and token-to-URL mapping |
| [[Unvalidated-Redirects]] | The core lab note: nine PHP redirect handlers (`redirect.php` … `redirect-9.php`) reviewed in order — a bare unvalidated `Location` header, URL-decoding variants, hash-integrity checks (plain, salted, and double MD5) shown to protect tampering but never the destination, and regex prefix validation with `@` blocking that still falls to `https://www.trusted.com.attacker.com`; each stage has a Key Points section explaining why the defence is insufficient |
| [[Open-Redirect-Payload]] | Large filter-bypass reference: userinfo `@` disguises, appended and look-alike subdomains, port and encoded-character forms, `javascript:` pseudo-protocol, single and double encoding, encoded newlines and whitespace, fragment tricks, backslash and multiple-slash variants, protocol-relative `//` forms, and nested/chained redirect parameters |

Two notes elsewhere complete the picture: [[Open-Redirect-Exploitation]] at the module root carries the chains and the verified validator-bypass table, and [[CRLF-injection]] in the HTTP Desync and Caching module covers header injection through the `Location` value.

## Practical Labs

> [!note] Hands-on labs
> The whole progression is inline in [[Unvalidated-Redirects]] — deploy it and work it in sequence.
>
> - **The graded series.** Drop `redirect.php` through `redirect-9.php` into a local web root and defeat each one in turn. Before moving on, write one sentence explaining what that file's author was trying to prevent and why it did not work.
> - **Hash-check exercise.** For the salted and double-MD5 versions, compute a valid hash for your own destination. This makes the point concretely: integrity is not authorisation.
> - **Bypass checklist drill.** Take the prefix-matching version (`redirect-9.php`) and work down [[Open-Redirect-Payload]] category by category, recording which classes the filter stops and which it does not.
> - **Raw-response discipline.** Do every confirmation with `curl -i` or a proxy so you see the status line and the `Location` header directly, instead of guessing from browser behaviour. Deliberately omit `-L` so the hop stays visible.
> - **Three mechanisms.** Add a `<meta http-equiv="refresh">` redirect and a fragment-driven client-side `location` assignment alongside the header-based one, then re-run your proxy capture. Confirm for yourself that the client-side case leaves no trace in proxy history.
> - **Chain demonstration.** In your own lab, place an open redirect behind a login `returnTo` parameter and observe how the post-authentication flow carries the victim off-origin. Then work the chains in [[Open-Redirect-Exploitation]] against the same lab.
>
> [[Lab-Open-Redirect-to-OAuth-Theft]] in the course-wide [[Practical-Labs/Readme|Practical Labs]] collection is this folder's guided lab, and it is the argument against treating open redirect as a low-severity finding: a self-hosted identity provider, client and attacker page in which a redirect flaw becomes full token theft.

## Best Practices

- Hunt by parameter name first — `url`, `next`, `redirect`, `redirect_uri`, `return`, `returnTo`, `dest`, `continue`, `goto`, `target` — then by behaviour, watching for any 3xx whose `Location` echoes something you supplied.
- Confirm from the raw response. A 3xx with an attacker-controlled `Location` is the finding; the browser may or may not follow it depending on scheme, mixed content, and interstitials.
- Establish which mechanism performs the redirect before you decide the parameter is not vulnerable. A fragment-driven client-side redirect never reaches the server, so an empty proxy history proves nothing.
- Read the validation code or infer it from error messages before reaching for the payload list. Knowing whether the check is a prefix, a substring, a blacklist, or a hash tells you which bypass family to try.
- Work bypasses in families rather than randomly: host confusion (`@`, appended subdomain, look-alike), path/slash confusion (`//`, `\`, `/%2f%2f`), encoding (single, double, encoded whitespace and CRLF), scheme (`javascript:`, `data:`), and chaining (nested redirect parameters).
- Test the `javascript:` scheme explicitly — where it works, the finding is no longer a redirect issue but script execution in the target origin, and the severity changes accordingly.
- Check whether the redirect is reachable *after* authentication. A `returnTo` that fires post-login is far more valuable to an attacker than one on a public page.
- Look for the redirect on OAuth and SSO endpoints specifically. A permissive `redirect_uri` match is the highest-impact instance of this class.
- Keep a note of every *same-site* redirector you find, even the ones that only reach in-scope hosts. Those are not phishing gadgets but they are exactly what a `SameSite=Lax` bypass needs — see [[SameSite-Cookie-Bypass]].
- Report the chain, not just the redirect. "Open redirect" gets triaged as low; "open redirect on the OAuth client's registered callback, enabling authorisation-code theft" does not.

## Security Considerations

> [!warning] A redirect proof of concept is a phishing link
> The artefact you produce is a working URL on the client's real domain that sends whoever clicks it somewhere else. Never send it to a real user, never post it anywhere public, and point it at a benign destination you control — a static page on your own host, not a live third party. Test only against applications you own or are explicitly authorised to test.

- Keep the destination harmless. A redirect to a well-known third-party site is fine as a demonstration in a lab; in a report, use your own domain so nobody is confused about intent and no traffic is sent to an uninvolved party.
- The payloads in [[Open-Redirect-Payload]] include `javascript:` vectors that read `document.cookie`. Those cross the line from redirect testing into script execution — use them only where script execution is in scope, and do not exfiltrate session data.
- Nested and chained redirect payloads can pull in external hosts. Substitute your own host for every `example.com`, `google.com`, or lab IP in the reference before running anything.
- Where the redirect target is fetched server-side rather than returned to the browser, you are in SSRF territory and may reach internal infrastructure. Stop and confirm scope before proceeding.
- The forward case is an access-control test, not a phishing one. Requesting an internal resource you are not entitled to is a real authorisation bypass — treat it with the same care as any other access-control finding and stop at proof, not at data.
- The remediation that actually works: do not accept a full URL. Accept an opaque token or an index and map it server-side to a known destination. If a URL must be accepted, parse it and compare the *host* against an exact allowlist — never a prefix, substring, or regex `contains` — reject anything that is not a relative path or an allowlisted absolute URL, reject non-`http(s)` schemes, and fall back to a safe default rather than to the user's value.
- Hash- or signature-based schemes only prevent tampering with a destination you already chose. They are not a substitute for validating the destination, which is exactly what the middle of the [[Unvalidated-Redirects]] series demonstrates.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Response says "Invalid Redirect URL" | A validation check is in front of the redirect. Identify its type before guessing: prefix regexes fall to an appended subdomain, `@` blocking falls to encoded or backslash forms, and hash checks fall as soon as you know the algorithm. |
| Redirect returns 200 with no `Location` header | The redirect may be performed client-side by JavaScript, or the parameter may be ignored entirely. Check the response body for a `location` assignment or a meta refresh — the three-mechanism section of [[Unvalidated-Redirects-and-Forwards]] lists what to grep for. |
| Parameter is reflected in `Location` but the browser stays put | The value may be relative, malformed, or a scheme the browser refuses. Inspect the raw header with `curl -i`; the header is the finding regardless of what the browser chose to do. |
| Absolute URLs are rejected but relative paths work | The check is probably rejecting `://`. Try protocol-relative `//attacker.com`, backslash variants, and encoded slash forms from [[Open-Redirect-Payload]]. |
| Encoded payload is rejected while the plain form is accepted, or vice versa | The application decodes at a different point than the check runs. Try single encoding, double encoding, and mixed case percent-encoding to find the mismatch. |
| Hash-protected redirect rejects your URL | Reproduce the hashing scheme from the source — the series covers plain, salted, and double MD5 — and compute a valid hash for your destination. If you cannot see the source, look for a leaked salt or a hash you can reuse. |
| `javascript:` payload does nothing | Modern browsers block `javascript:` in `Location` headers; it usually only works where the redirect is performed client-side by assigning to `location`. Check where the redirect actually happens. |
| Redirect works logged out but not logged in | The authenticated flow may use a different, validated handler. Map both paths — the authenticated one is the higher-impact target if it is vulnerable. |
| Same URL behaves differently under `curl` and in the browser | The application may be varying on `User-Agent`, `Accept`, or a bot check, or the browser may be applying an interstitial. Compare the two raw exchanges side by side rather than assuming one is wrong. |
| The URL serves different content but the address bar never changes | That is a forward, not a redirect. Re-frame the test as access control: can you reach a resource the current role should not be served? |
| Finding is triaged as informational | You reported the mechanism, not the impact. Demonstrate the chain from [[Open-Redirect-Exploitation]]: phishing on the trusted domain, an OAuth callback carrying an authorisation code off-origin, a `SameSite` bypass, or an SSRF allowlist bypass. |
| Nothing looks vulnerable but the app clearly redirects a lot | The destination may be an internal token or index rather than a URL — which is the correct design. Confirm by tampering with the token and observing the safe-default fallback. |

## References

- [PortSwigger Web Security Academy — DOM-based open redirection](https://portswigger.net/web-security/dom-based/open-redirection)
- [OWASP Cheat Sheet — Unvalidated Redirects and Forwards](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)
- [OWASP Web Security Testing Guide — Testing for Client-side URL Redirect](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/04-Testing_for_Client-side_URL_Redirect)
- [MDN Web Docs — HTTP redirections](https://developer.mozilla.org/en-US/docs/Web/HTTP/Redirections)
- [MDN Web Docs — Location header](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Location)
- [RFC 9110 — HTTP Semantics, §10.2.2 Location](https://www.rfc-editor.org/rfc/rfc9110#section-10.2.2)
- [PHP Manual — header()](https://www.php.net/manual/en/function.header.php)

## Related Notes

- [[Open-Redirect-Exploitation]] — the exploitation half of this class: OAuth code theft, SSRF allow-list bypass, `SameSite` bypass, phishing, `Referer` leakage, and scheme escalation.
- [[OAuth-SAML-and-SSO-Attacks]] — a permissive `redirect_uri` or `RelayState` turns an open redirect into authorisation-code and token theft.
- [[SameSite-Cookie-Bypass]] — a same-site redirector is the gadget that moves a forged request back inside a `SameSite` carve-out.
- [[CRLF-injection]] — injecting into the `Location` value itself, the header-splitting neighbour of this class.
- [[Cross-Site-Scripting(XSS)]] — the `javascript:` pseudo-protocol case escalates a redirect into script execution in the target origin.
- [[HTML-Injection-Vulnerability]] — the other "attacker controls a URL rendered by the page" class, exploited for phishing in the same way.
- [[Cross-Origin-Resource-Sharing-(CORS)]] — redirect chains interact with origin checks and can undermine allowlists.
- [[Same-Origin-Policy]] — redirects move the user across origins, which is why the trust transfer matters.
- [[Client-Side-Attacks/Readme|Client-Side Attacks]] — parent module hub and map of content

## Navigation

- **Home:** [[Client-Side-Attacks/Readme|Client-Side Attacks]]
