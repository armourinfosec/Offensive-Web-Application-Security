# Apache HTTP Server Confusion Attacks

Roughly 136 Apache HTTP Server modules all read and write the same `request_rec` struct, but nothing forces them to agree on what any given field in it actually *means* — and that shared ambiguity, not a single implementation bug, is the root cause behind nine CVEs Orange Tsai grouped together as "Confusion Attacks" (Black Hat USA 2024).

> [!warning] Authorized use only
> These techniques reach source-code disclosure, cross-vhost file read, authentication-control bypass, and RCE on real Apache HTTP Server deployments. All are fixed in httpd 2.4.60. Test only systems you own, have explicit written authorization to test, or a disposable lab you control; several of the demonstrated escalation chains (Redmine, PHPUnit) target specific vulnerable third-party software, not Apache itself.

---

## Overview

Apache HTTP Server's module architecture is its strength and, per this research, its structural weakness: `mod_rewrite`, `mod_proxy`, `mod_cgi`, `mod_dir`, `mod_authz_core` and roughly 130 others all cooperate by reading and mutating one shared `request_rec` struct as a request moves through Apache's processing phases. Nothing in that architecture enforces a single, agreed meaning for fields like `r->filename` — one module may treat it as a literal filesystem path, another as a URL still awaiting further resolution, and a third as something else entirely depending on which phase is currently running. Orange Tsai's Black Hat USA 2024 talk names this **"Confusion Attacks"**: three families of semantic ambiguity, nine CVEs, roughly 20 distinct techniques, and 30+ real-world case studies, every one of them fixed in **httpd 2.4.60** with patches the release notes describe as non-backward-compatible.

The three families:

- **Filename Confusion** — `r->filename` means "filesystem path" to some modules and "URL, not yet resolved" to others.
- **DocumentRoot Confusion** — `mod_rewrite`'s substitution logic tries a rewritten value both as an absolute path and as a DocumentRoot-relative path, and the two interpretations disagree about what is reachable.
- **Handler Confusion** — a 1996-era fallback rule that copies `r->content_type` into `r->handler` when the handler is unset, letting a script control how Apache will re-process a *second* request it does not know is coming.

---

## Filename Confusion

### CVE-2024-38474 — path truncation and misleading module dispatch

`mod_rewrite`'s `splitout_queryargs()` function unconditionally truncates the rewritten value at the first `?` or its encoded form `%3F` — a rule that makes sense when the substitution target is a URL (where `?` starts the query string) but is actively wrong when the substitution target is being used as a **filesystem path**, where `?` is just a character. Two consequences follow:

- **Path truncation.** A request for `/user/orange%2Fsecret.yml%3F` gets truncated at the encoded `?`, stripping the trailing path segment and letting an attacker reach a path Apache's access rules did not intend to expose.
- **Misleading `RewriteFlag` assignment.** Because the flag-assignment logic that decides how to handle the rewritten filename runs against the *truncated* value, an attacker can upload an image (e.g. a `.gif`) containing embedded PHP, then request it with a suffix crafted so the truncation makes `mod_rewrite` match a `.php`-handling rule against what should have been treated as a static image — executing the embedded PHP. This was demonstrated live, popping `uid=33(www-data)`.

### CVE-2024-38473 — `<Files>` ACL bypass via path/URL disagreement

An `<Files "admin.php">` directive is an access-control guard, and Apache evaluates it by comparing `r->filename` — treating it as a **path**. But when the request is proxied onward to PHP-FPM via `mod_proxy`, PHP-FPM treats the very same string as a **URL**. A request for `admin.php%3Fooo.php` fails the `<Files>` path-comparison guard (it does not literally equal `admin.php`), so Apache's ACL lets it through — but PHP-FPM, parsing the same value as a URL, still resolves and executes `admin.php`. The access-control directive and the thing it was meant to protect disagree about what string they are looking at, and the attacker reaches an endpoint that was explicitly denied, unauthenticated.

---

## DocumentRoot Confusion — CVE-2024-38475

`mod_rewrite` tries a rewrite substitution **both** as an absolute filesystem path and as a path relative to the configured `DocumentRoot`. Combined with the path-truncation primitive above, this produces near-arbitrary filesystem read, demonstrated against several real targets:

- **Cross-vhost source disclosure.** CGI and PHP source code from a *different* virtual host on the same server, read through a path traversal that DocumentRoot Confusion resolves outside the requesting vhost's intended root.
- **The Debian/Ubuntu "local gadget."** Both distributions ship a default `<Directory /usr/share>` allow-all configuration. Because `/usr/share` legitimately contains many third-party web applications and their static assets, this default becomes a reachable gadget once DocumentRoot Confusion lets a request resolve into it:
  - **Info disclosure** via `websocketd`, Nginx, and Jetty configuration files sitting under `/usr/share`.
  - **XSS** via LibreOffice's bundled `help.html`, which reads and reflects `window.location.href` unsanitized.
  - **LFI** via example scripts shipped with `jpgraph`, `jquery-jfeed`, and Moodle.
  - **SSRF** via `magpierss`'s bundled debug script.
  - **RCE** by reaching a stale, vulnerable copy of PHPUnit (CVE-2017-9841) — the only RCE gadget Orange Tsai's write-up names under `/usr/share`. Any other default-credential admin tool that happens to be installed there (a phpLiteAdmin instance, for example) is a plausible but not source-documented extension of the same gadget.
- **Symlink jailbreaks.** `FollowSymLinks` is on by default, and DocumentRoot Confusion lets a request traverse through a symlink an attacker did not create but that already exists on the host, reaching configuration files for Cacti, Solr, MediaWiki, and SimpleSAMLphp that sit outside any single vhost's intended boundary.
- **Double-hop Redmine RCE.** A symlink jailbreak reads Redmine's `secret_key.txt`; the disclosed key is then used to forge a Rails Marshal-serialized session cookie, and deserializing that forged cookie server-side reaches RCE — DocumentRoot Confusion supplying the file-read primitive that an unrelated deserialization bug then escalates. See [[Insecure-Deserialization-Chains]] for the Marshal/Ruby deserialization mechanics this chain depends on.

---

## Handler Confusion — CVE-2024-38476

A legacy Apache behavior dating to 1996: when a request's `r->handler` is not explicitly set, Apache falls back to copying whatever is in `r->content_type` into the handler field. This becomes attacker-controllable through RFC 3875's CGI "local redirect" mechanism — a CGI script can respond with `Location: /some/path` plus HTTP status 200 (rather than a normal redirect status), which tells Apache to internally reprocess the request against the new path **using the Content-Type the CGI script itself set on the first response**. Because that Content-Type flows into the fallback-handler assignment on the reprocessed request, a malicious or compromised CGI script effectively chooses how Apache will treat the second, internally generated request:

- **`Require local` bypass** — reaching `server-status` (normally restricted to local access) from a remote client.
- **Forcing image files to execute as PHP** — the attacker-chosen Content-Type on the local-redirect response makes Apache treat an otherwise-static image file as PHP source on the reprocessed request.
- **Full SSRF** via `Content-Type: proxy:http://...`, handing the reprocessed request straight to `mod_proxy` with an attacker-chosen destination.
- **Unix-socket FastCGI reach** via `proxy:unix:/run/php/php-fpm.sock|fcgi://...`, letting the local-redirect trick target a FastCGI socket directly.
- **RCE via PEAR's bundled `pearcmd.php`**, whose `run-tests` command accepts attacker-influenced arguments once Handler Confusion routes a request into it as PHP.

Affected modules — anything that can generate a CGI-style local redirect — include `mod_cgi`, `mod_cgid`, `mod_wsgi`, `mod_uwsgi`, `mod_fastcgi`, `mod_perl`, `mod_asis`, `mod_fcgid`, and `mod_proxy_scgi`.

**Related credited finding:** a ModSecurity "double-response" bug (originally credited to Max Dmitriev, ZeroNights 2021) causing source-code disclosure via mishandling of `AP_FILTER_ERROR`, cited by this research as an earlier instance of the same output-filter-confusion category.

---

## Other CVEs in the same research

| CVE | Description |
| :-- | :-- |
| CVE-2024-38472 | Windows UNC-path SSRF via `apr_filepath_merge`, escalating to NTLM relay. Two trigger paths: the request parser with `AllowEncodedSlashes On` / `MergeSlashes Off`, or a type-map (`.var`) file upload. |
| CVE-2024-39573 | SSRF via an attacker-controlled `RewriteRule` substitution prefix reaching `mod_proxy`. |
| CVE-2024-38477 | Denial of service in `mod_proxy`. |
| CVE-2023-38709 | HTTP response splitting. |

---

## Impact

| Outcome | Mechanism | Typical severity |
| :-- | :-- | :-- |
| Remote code execution | Filename-confusion filter bypass onto an uploaded PHP-in-image payload; Handler-Confusion PEAR `pearcmd.php` reach; stale PHPUnit reached via the Debian `/usr/share` gadget | Critical |
| Access-control bypass | `<Files>` path/URL disagreement (CVE-2024-38473); `Require local` bypass on `server-status` | High–Critical |
| Cross-vhost source and configuration disclosure | DocumentRoot Confusion path resolution outside the requesting vhost | High |
| SSRF | `Content-Type: proxy:http://...` local-redirect trick; `RewriteRule` substitution-prefix SSRF (CVE-2024-39573) | High |
| NTLM relay | Windows UNC-path SSRF via `apr_filepath_merge` (CVE-2024-38472) | High |
| XSS | LibreOffice `help.html` reflecting `window.location.href`, reached through the `/usr/share` gadget | Medium |
| Denial of service | `mod_proxy` DoS (CVE-2024-38477) | Medium |

---

## Detection

- **Patch level is the single strongest signal.** All nine CVEs are fixed in httpd 2.4.60; any older build is exposed to the full set of techniques above.
- **Encoded `?` (`%3F`) in path segments of otherwise ordinary-looking file requests** is unusual outside deliberate query-truncation abuse — log and alert on it in request paths (not just query strings).
- **Requests resolving outside the expected vhost's DocumentRoot**, especially any reaching `/usr/share` on a Debian/Ubuntu host, are the DocumentRoot Confusion signature — baseline what your `/usr/share` allow-all default actually exposes and alert on any request touching it.
- **CGI/FastCGI responses returning `Location:` with HTTP 200** (rather than a 3xx status) are the RFC 3875 local-redirect mechanism Handler Confusion abuses — this pattern is rare in legitimate CGI output and worth its own alert.
- **`server-status` or other `Require local`-gated endpoints reached from a non-local source IP** indicates a successful Handler-Confusion bypass.
- **Outbound proxy connections from `mod_proxy` to unexpected internal hosts or Unix sockets** following a request with `proxy:` embedded in header or body content.

---

## Remediation

1. **Upgrade to Apache HTTP Server 2.4.60 or later.** This is the only complete fix; the release is explicitly non-backward-compatible in places because closing the underlying semantic-ambiguity bugs required changing how several modules interpret shared struct fields.
2. **Do not rely on the Debian/Ubuntu default `<Directory /usr/share>` allow-all configuration** on any host running `mod_rewrite`, `FollowSymLinks`, or any DocumentRoot-relative substitution logic — tighten it explicitly, since it functions as a pre-installed gadget the moment any Filename or DocumentRoot Confusion primitive is reachable.
3. **Disable `FollowSymLinks` where it is not a genuine operational requirement**, or scope it narrowly with `SymLinksIfOwnerMatch`, to remove the symlink-jailbreak escalation path.
4. **Audit every module in the request path for reliance on `r->filename` semantics**, not just `mod_rewrite` — the confusion is structural to the shared `request_rec`, and a custom or third-party module making its own assumption about that field is exposed to the same class even after the upstream Apache patch.
5. **Keep third-party software under any web-exposed directory patched and off default credentials** — the Debian gadget chain above only works because a stale PHPUnit instance happened to be reachable; that's not an Apache bug, but it was the actual RCE sink in the demonstrated chain. Any other unpatched or default-credential admin tool installed under `/usr/share` would be an equally plausible sink.
6. **Restrict `Require local` endpoints (`server-status`, `server-info`) with network-layer controls** in addition to Apache's own access directives, so a Handler-Confusion bypass of the application-layer check does not automatically grant reachability.

---

## References

- Orange Tsai — Confusion Attacks: Exploiting Hidden Semantic Ambiguity in Apache HTTP Server, Black Hat USA 2024 — <https://blog.orange.tw/posts/2024-08-confusion-attacks-en/>
- Apache HTTP Server 2.4.60 changelog — <https://httpd.apache.org/security/vulnerabilities_24.html>
- RFC 3875 — The Common Gateway Interface (CGI) Version 1.1 — <https://www.rfc-editor.org/rfc/rfc3875>
- CVE-2024-38474, CVE-2024-38473, CVE-2024-38475, CVE-2024-38476, CVE-2024-38472, CVE-2024-39573, CVE-2024-38477, CVE-2023-38709 — Apache HTTP Server Security Advisories — <https://httpd.apache.org/security/vulnerabilities_24.html>
- CWE-706 — Use of Incorrectly-Resolved Name or Reference — <https://cwe.mitre.org/data/definitions/706.html>

---

## Related

- [[Local-File-Inclusion(LFI)]] — the file-read primitive DocumentRoot Confusion generalizes past a single vhost.
- [[Server-Side-Request-Forgery]] — the SSRF outcomes reached via `Content-Type: proxy:...` and the `RewriteRule` substitution-prefix bug.
- [[Insecure-Deserialization-Chains]] — the Rails Marshal cookie-forgery step that completes the double-hop Redmine RCE chain.
- [[HTTP-Request-Smuggling]] — the sibling parser-disagreement attack: front-end/back-end desync instead of intra-server module disagreement.
- [[Misconfiguration-Vulnerabilities]] — the Debian/Ubuntu `/usr/share` allow-all default that turns DocumentRoot Confusion into a pre-installed gadget chain.
- [[Server-Side-Attacks/Readme|Server-Side Attacks]] — module hub.
