# Server-Side Includes Injection

Server-Side Includes (SSI) are directives the web server itself evaluates while assembling a page, before the response ever leaves the server. They predate application-layer templating as the lightweight way to pull a shared header into every page or print a request variable without writing a full CGI script. Where an application echoes user input into a page that the server still parses for SSI, an attacker can inject their own directives — and on Apache, the most powerful of them runs an OS command.

## Overview

An SSI directive has the general form:

```html
<!--#element attribute=value attribute=value ... -->
```

It looks like an HTML comment, which is exactly the point: any client that doesn't parse SSI (a browser, most WAFs, most XSS filters) sees inert markup, while the web server rewrites it into output before delivery. Apache's `mod_include` and nginx's `ngx_http_ssi_module` both implement it, with materially different command sets — the difference matters for this note's escalation section.

### Apache (`mod_include`) directive reference

Verified against the Apache 2.4 `mod_include` documentation:

| Directive | Purpose | Example |
| --- | --- | --- |
| `echo` | Print a variable | `<!--#echo var="QUERY_STRING" -->` |
| `include` | Insert a file, CGI output, or another URL-addressable resource | `<!--#include virtual="/cgi-bin/example.cgi?arg=1" -->` |
| `exec` | Run a shell command or CGI script | `<!--#exec cmd="perl /path/script arg1" -->` |
| `fsize` / `flastmod` | Print a file's size or last-modified time | `<!--#fsize file="report.html" -->` |
| `config` | Set the error message, date format, or size format used by other directives | `<!--#config timefmt="%R, %B %d, %Y" -->` |
| `set` | Assign a variable | `<!--#set var="category" value="help" -->` |
| `printenv` | Dump every available variable | `<!--#printenv -->` |
| `if` / `elif` / `else` / `endif` | Conditional inclusion, using `ap_expr` syntax | `<!--#if expr="$QUERY_STRING = /^sid=/" -->` |

`exec` takes either `cgi="/path"` (invoked through the standard CGI mechanism) or `cmd="shell command"` (executed directly via `/bin/sh`, with **no restriction to the CGI directory**). Apache's own documentation prefers `include virtual` over either form: *"The use of `#include virtual` is almost always preferred to using either `#exec cgi` or `#exec cmd`... [it] is much better tested and maintained."*

### nginx (`ngx_http_ssi_module`) has no `exec`

nginx's supported command set is `block`, `config`, `echo`, `if`/`elif`/`else`/`endif`, `include`, and `set` — no `exec` directive at all, documented or otherwise. Command execution through nginx SSI is only reachable indirectly, by pointing `include virtual` at a proxied/FastCGI/uwsgi/SCGI/gRPC upstream that itself executes code. Treat "SSI injection" on nginx as a file-disclosure and internal-request primitive, not direct RCE the way Apache's `exec cmd` is.

## Where SSI is enabled

SSI does not run by default; two things have to be true, and either can be checked from outside:

- **A directory-scoped `Options +Includes`** (Apache) — set in a `<Directory>` block or, if `AllowOverride Options` permits it, in `.htaccess`. `Options +IncludesNOEXEC` enables `include`/`echo`/etc. but **completely disables `exec`**.
- **A MIME/filter binding that triggers processing**, typically `AddType text/html .shtml` plus `AddOutputFilter INCLUDES .shtml`, or the legacy `XBitHack on` (any `text/html` file with the execute bit set is treated as server-parsed). On nginx, `ssi on;` in the relevant `http`/`server`/`location` block.

The `.shtml` extension is the conventional signal, but the WSTG is explicit that its absence proves nothing — an operator can bind the INCLUDES filter to `.html` directly, and `XBitHack` needs no distinguishing extension at all.

## How to test

1. **Fingerprint SSI support first** — knowing which directives the server honours (Apache vs. nginx) tells you whether `exec` is even worth attempting.
2. **Enumerate every input vector**, not just visible form fields — the WSTG flags headers and cookies specifically, since those are frequently reflected into logs or admin views that *are* SSI-processed even when the public page is not.
3. **Probe the filter.** SSI directives depend on a narrow character set: `< ! # = / . " -` plus alphanumerics. If a field passes all through unmodified, injection is plausible.
4. **Confirm with a low-risk directive before attempting `exec`.** `<!--#echo var="DATE_LOCAL" -->` proves the parser is live without running anything.

### Header-based payload

Many applications reflect request headers into logs or admin dashboards that are themselves server-parsed:

```http
GET / HTTP/1.1
Host: target.example
Referer: <!--#exec cmd="/bin/ps ax"-->
User-Agent: <!--#include virtual="/proc/version"-->
```

`ps ax` and `/proc/version` are cheap, unambiguous proof of execution/disclosure with no side effects — a sensible first confirmation before anything more invasive.

### Encoded forms and blind SSI

Where a field strips literal `<`/`>`, HTML-entity encoding the directive (`&lt;!--#exec cmd=&quot;id&quot;--&gt;`) often survives — it decodes to a live tag *after* the filter runs but *before* the SSI parser evaluates it. Try both raw and entity-encoded forms against every vector.

If a directive is stored (a profile field, a filename) rather than reflected immediately, it does not fire until the server next renders the page containing it — the same trigger-timing model as stored XSS. Confirm execution out-of-band (a callback URL in `include virtual`, or a `sleep`-equivalent via `exec cmd`) rather than expecting an immediate response.

## Escalation to command execution

On Apache with `exec` enabled (the default unless `IncludesNOEXEC` is set), `<!--#exec cmd="..."-->` is direct, unrestricted command execution via `/bin/sh` — no CGI wrapper, no argument sanitisation beyond what the shell itself imposes. Where `IncludesNOEXEC` blocks `exec` (a common Apache hardening default), `include virtual` still discloses arbitrary readable files within the document root and can invoke any CGI script reachable by URL, which is a smaller but still material foothold. On nginx, absent a genuinely dangerous upstream wired to `include virtual`, the ceiling is server-side request forgery and file/response disclosure rather than direct command execution — see [[Server-Side-Request-Forgery]] for that angle.

## Tools

- **`grep`** across source or a downloaded response set for `<!--#` — the fastest way to confirm SSI is templated into a codebase at all.
- **Burp Suite / OWASP ZAP** as an intercepting proxy to place directives in headers, cookies, and body fields systematically.
- **Apache `mod_include`** and **nginx `ngx_http_ssi_module`** documentation — read the live docs for the target's actual server before assuming directive availability; the two implementations diverge exactly where it matters most (`exec`).

## Impact

| Aspect | Detail |
| --- | --- |
| Apache, `exec` enabled | Full remote command execution as the web server user. |
| Apache, `IncludesNOEXEC` | File disclosure via `include file`/`include virtual`; CGI invocation still possible. |
| nginx | File/response disclosure and internal-request pivoting via `include virtual`; no documented direct command path. |
| Any implementation | Environment/request variable disclosure via `echo`/`printenv` — often enough to leak internal paths, session identifiers, or config values reflected into the environment. |

## Detection

- Alert on any user-controlled field, header, or stored value containing `<!--#` (raw) or its entity-encoded form `&lt;!--#`.
- Monitor for requests to `.shtml` resources, or to any path known to be SSI-processed, carrying the restricted character set (`< ! # = / . " -`) in query strings or headers.
- On Apache, set `SSIErrorMsg` to a generic string in production so a probing attacker can't distinguish a syntax-error response from a filtered one — leaving the default reveals exactly how far a payload got.
- Log-review for `ps`, `id`, `cat /etc/passwd`, or outbound-callback commands appearing inside otherwise-benign-looking request fields is a strong signal of an active `exec` attempt.

## Remediation

- **Disable `exec` outright** with `Options +IncludesNOEXEC` wherever SSI is only needed for includes/variables — the majority of legitimate uses — removing RCE from the class while keeping the feature.
- **Disable SSI entirely** on any directory that doesn't need it; default to `Options -Includes`, opt in per directory.
- **Always encode user-supplied data before echoing it** — `<!--#echo encoding="entity" var="..." -->` — which Apache's own docs state as an XSS-prevention measure and which also blocks a reflected value from itself containing a live directive.
- **Never build SSI-processed pages from unsanitised input**; treat a value flowing into a `.shtml` file exactly as you would a value written into a template engine.
- **Prefer a modern templating layer** for anything beyond a static shared header/footer — SSI has no output-encoding-by-default and no sandboxing.

## References

- OWASP Web Security Testing Guide v4.2 — [WSTG-INPV-08: Testing for SSI Injection](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/08-Testing_for_SSI_Injection)
- Apache HTTP Server 2.4 documentation — [mod_include](https://httpd.apache.org/docs/2.4/mod/mod_include.html), the authoritative directive reference this note's syntax is drawn from.
- nginx documentation — [ngx_http_ssi_module](https://nginx.org/en/docs/http/ngx_http_ssi_module.html), confirming the absence of an `exec` command in nginx's SSI implementation.

## Related

- [[Command-Injection-Payload]] — the hub note this case was previously a subsection of; still the place for the broader OS command injection payload catalogue and Shellshock.
- [[OS-Command-Injection]] — the parent vulnerability concept SSI's `exec` directive ultimately reaches.
- [[Command-Injection-Filter-Bypass]] — general filter-evasion technique, applicable once a character-restriction filter is identified above.
- [[Server-Side-Request-Forgery]] — the more relevant impact model on nginx targets, where `include virtual` reaches internal URLs rather than a shell.
- [[Code-Injection]] — sibling injection class where the sink is a language interpreter rather than the shell or SSI parser.
