# Cross-Site Scripting (XSS)

Cross-Site Scripting (XSS) is still a **critical web security risk** that involves attackers injecting malicious scripts into otherwise trustworthy sites, causing others’ browsers to execute the attacker’s code. The ramifications range from **credential theft** to possible **full system compromise**.

## How XSS Works

- Occurs when untrusted data (often user input) is inserted into web pages without validation and sanitization.
- Most commonly uses JavaScript, but can exploit any language the browser supports.
- The attacker’s script runs whenever another user views the crafted page or link, under the context of the vulnerable site.

## Types of XSS Attacks

- **Reflected XSS:** The payload is reflected off the web server (usually via a parameter in the URL).
- **Stored (Persistent) XSS:** The payload is saved (for instance, in a database) and rendered repeatedly to victims.
- **DOM-based XSS:** The vulnerability is present in the client-side code, where the DOM is manipulated insecurely, and may not involve sending malicious code to the server.

## Risks and Impact

- Stealing authentication cookies, session tokens, or sensitive data.
- Impersonating users, keylogging, phishing, or installing malware.
- Modifying site content (defacement) or redirecting users to malicious sites.
- XSS prevalence has grown due to the increased use of dynamic, JavaScript-heavy applications.
- In worst cases, especially where admin accounts are compromised, this can lead to full application or system takeover.

## Prevention

- **Sanitize and Encode Inputs:** Always treat user input as untrusted. Encode data based on context (HTML, JS, attribute, URL, etc.).
- **Use Secure Frameworks/Libraries:** Opt for frameworks that help manage output encoding and automatically mitigate XSS.
- **Content Security Policy (CSP):** Enforce strong CSPs to block inline and unauthorized scripts:

```bash
Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-src 'none'; base-uri 'none';
```
- **Test and Review:** Frequent code reviews and vulnerability scanning (tools like Burp Suite, ZAP, etc.).
- **Keep Dependencies Updated:** Many 2025 XSS incidents stem from outdated third-party components—patch regularly.

## XSS: Latest Trends and Real-World Vulnerabilities (2025)

### Recent XSS Vulnerabilities (2025)

| Product/Platform           | Vulnerability Type | Description                                                      | Published        |
|----------------------------|-------------------|------------------------------------------------------------------|------------------|
| Palo Alto PAN-OS           | Reflected XSS     | Crafted portal links enable phishing, resulting in code execution | May 14, 2025     |
| Sitekit Web Application    | Stored XSS        | Inadequate input filtering allows persistent injection            | Mar 27, 2025     |
| DevaslanPHP Project Mgmt   | Stored XSS        | Tickets can contain XSS payloads, fired on admin/user view        | Jul 31, 2025     |
| AnQiCMS                    | Stored XSS        | Attackers inject XSS in content management features               | Jul 31, 2025     |

### Evolving XSS Techniques

- **Mutation XSS (mXSS):** Attackers exploit browser parsing quirks—payload mutates after sanitizer, evading filters.
- **Polyglot Payloads:** Work across HTML, JS, JSON, exploiting inconsistent filtering.
- **Advanced Encoding/Obfuscation:** Use of Base64, Unicode, and URL encoding to hide payloads, such as:

```text

%3Cscript%3Ealert('XSS')%3C%2Fscript%3E

```
- **Persistent DOM-based XSS:** Store payloads in mechanisms like localStorage; script executed client-side later.
- **Blind and PostMessage XSS:** Attack fires only for users with special privileges (like admins); harder to detect and track.

### Modern Defense Techniques

- Input validation (prefer whitelist validation).
- Contextual output encoding (encode for HTML, JS, URLs, etc.).
- Rely on trusted, updated security libraries (e.g., DOMPurify for browser) — **but keep the library itself patched to the latest release**; see "DOMPurify Mutation-XSS (mXSS) Bypasses" below for why an out-of-date sanitizer is not a durable defense on its own.
- Enforce restrictive CSP headers.
- Disable legacy HTTP methods not required (e.g., TRACE).
- Aggressive patch management and vulnerability scanning.
- Never depend on blacklists alone; always layer defenses.

## DOMPurify Mutation-XSS (mXSS) Bypasses

DOMPurify is the most widely recommended browser-side HTML sanitizer (referenced above under "Modern Defense Techniques"), but between versions ≤3.1.0 and 3.1.2 it was bypassed by a chain of **mutation XSS (mXSS)** techniques documented by researcher Mizu. Mizu's write-up is a useful case study in why "use a sanitizer" is necessary but not sufficient — it also has to be current, and its guarantees depend on subtle browser-parser behavior the sanitizer itself doesn't fully control.

### Why mXSS happens

DOMPurify's pipeline is: parse the input with `DOMParser` (`_initDocument`) → walk the resulting tree with `_createNodeIterator` → sanitize each element/attribute against an allowlist (`_sanitizeElements`, `_sanitizeAttributes`, recursing into `<template>` fragments via `_sanitizeShadowDOM`) → serialize the *sanitized* tree back out via `.innerHTML`. The root cause of mXSS is that **the same markup means different things depending on namespace**: `<style>` is inert raw text in the HTML namespace, but the same tag is parsed as regular HTML content inside an SVG or MathML subtree. Namespace switches are triggered by MathML/HTML "integration points" — `<mi>`, `<mo>`, `<mn>`, `<ms>`, `<mtext>` (MathML text integration points) and `<annotation-xml>`, `<foreignObject>`, `<desc>`, `<title>` (HTML integration points). A tree that looks inert when DOMPurify inspects it in one namespace can be **re-parsed into a different, dangerous tree** the moment the browser re-parses the serialized output during the final `.innerHTML` assignment — this re-parse step is what turns a surviving "invalid" fragment into a working mutation gadget.

### The bypass chain (per the source, none of these carry an assigned CVE)

1. **≤3.1.0 — node-flattening + "in caption" quirk.** Browsers flatten deeply nested DOM trees once a depth limit is exceeded (~512 in browsers; libxml2-based parsers around 255). Nesting roughly 500 `<div>` elements, then closing with an `<svg><title>` structure that abuses the HTML-parser's "in caption" insertion-mode stack-popping behavior (which is namespace-blind), lets a `<style>` tag land inside an SVG context where DOMPurify treated it as inert text but the browser re-parses it as live markup. Credited to researcher `@IcesFont`.
2. **≤3.1.1 — DOM-clobbering the depth counter.** After cure53 patched the flattening bug by adding a `__depth` counter capped at 255, the counter itself turned out to be **DOM-clobberable**: an attacker-controlled `<form><input name="parentNode">` can override the property the counter walks via `parentNode`, letting two chained 255-deep segments add up to depth ~510 and defeat the cap. Firefox was not affected by this specific variant.
3. **≤3.1.2 — second-order DOM clobbering via attribute trimming.** After cure53 blocked all HTML integration points and added a `getParentNode` helper that resolves clobbered getters, Mizu found that `_sanitizeAttributes` itself **trims whitespace from `id` attributes during sanitization** (e.g. `<form id="x ">` becomes `<form id="x">`), which can create a form-association clobbering opportunity that did not exist in the pre-sanitized input. This was combined with an "elevator" mutation that abuses the browser's automatic `<image>` → `<img>` conversion in the HTML namespace, since `<a>` is one of the few tags DOMPurify's `COMMON_SVG_AND_HTML_ELEMENTS` list (`title`, `style`, `font`, `a`, `script`) allows in both SVG and HTML namespaces. Firefox again behaved differently and was not affected, due to differing second-order-clobbering semantics.
4. **Triple-HTML-parsing bypass** (credited jointly to Mizu, `@ryotkak`, and `@hash_kitten`). Targets applications that sanitize the *same* string with DOMPurify **twice** — cited as a real pattern in Mermaid.js's `sanitizeText`/`sanitizeMore` functions. A repeating reorder unit — `<form><h1></form><table><form></form></table></form></table></h1></form>` — repeated roughly 500 times defers the XSS-triggering mutation until the *third* HTML parse, after the first two sanitization passes have each seen an apparently-safe tree. Confirmed by the source across Chromium, Firefox, and Safari, with `<marquee>`/`<applet>`/`<object>` substitutable for `<table>`; also demonstrated against outdated mermaid.js builds in production.

### The fix (DOMPurify 3.1.3)

Rather than patch each gadget individually, cure53's 3.1.3 release addressed the shared root cause: it now strips any attribute matching the HTML-comment-smuggling pattern that every one of the above bypasses relies on, catching multi-parse mutations during the very first sanitization pass instead of trying to predict every namespace-confusion combination.

### What this means for defenders

- **Pin and update DOMPurify to ≥3.1.3** — this class of bug was fixed structurally, not just patched per-gadget, but only in that release and later.
- Avoid **double-sanitizing the same string** (the triple-parse bypass specifically targets that pattern) — sanitize once, as close to the point of insertion as possible.
- Don't treat "we use DOMPurify" as a checkbox; mXSS-class bugs are a recurring category (this is the second documented mXSS bypass wave against the library), so sanitizer choice must be paired with a version/patch policy, not just adoption.
- Mizu's own closing observation is worth repeating as a supply-chain point: DOMPurify's security currently leans on a small circle of named researchers (`@IcesFont`, `@hash_kitten`, `@ryotkak`, `@cure53berlin`) finding and reporting these gadgets — it is not a solved problem class.

Source: Mizu, ["Exploring the DOMPurify library: Bypasses and Fixes"](https://mizu.re/post/exploring-the-dompurify-library-bypasses-and-fixes). The site's general CVE index (CVE-2023-3975, CVE-2023-3974, CVE-2023-3973, CVE-2022-3133, CVE-2022-3127, CVE-2022-29361, CVE-2022-2342, CVE-2022-1850, CVE-2022-1849) is unrelated to the four bypasses described here — none of those four have an assigned CVE per this source.

### Latest Example Payloads

- **Event Handler Bypass:**
```html
<xss onafterscriptexecute=alert(1)><script>1</script>
```

_Leverages less common DOM event handlers in newer browsers._

- **Encoded XSS Vector:**

```html
<img src=x onerror="&#97;&#108;&#101;&#114;&#116;(1)">
```

_HTML encoded payload can bypass basic filters._


### Quick Checklist

- Validate and sanitize all user input.
- Output-encode for context (HTML, JS, attributes, URLs).
- Use frameworks and security libraries.
- Deploy and monitor a Content Security Policy.
- Patch dependencies and platforms frequently.
- Regularly perform code reviews and security scans.
- Combine multiple layers of filtering and checks.

> **XSS attacks continue to evolve in sophistication; always keep abreast of latest payloads, prevention tactics, and response strategies.**

For comprehensive and current cheat sheets on vectors and prevention, refer to resources from PortSwigger and OWASP.

**What’s new in this update:**

- Aligned terminology for 2025 (mutation/polyglot examples, modern defense stack).
- Updated notable real-world 2025 vulnerabilities.
- Highlighted evolving exploitation approaches (e.g., blind XSS, advanced encodings).
- Streamlined prevention with focus on modern application architectures.
- Fixed minor formatting and Markdown best practices for clarity.
## Related
- [[Fuzzing-XSS-via-Nested-Parsers]] — black-box fuzzing methodology for XSS bugs caused by chained BBCode/Markdown/auto-linker parsers
- [[DOM-Based-Cross-Site-Scripting]] — sibling note covering the client-side DOM variant described under "Types of XSS Attacks"
- [[Content-Security-Policy-Bypass]] — sibling note showing the adversarial flip of the CSP defense recommended in "Prevention"
- [[HTML-Injection-Vulnerability]] — closely related injection class; HTML injection is often the foothold that escalates to XSS
- [[Session-Management/Session-Management|Session Management]] — XSS is the primary vector for session-token theft
- [[Cross-site-Request-Forgery-(CSRF-XSRF)]] — XSS can be chained to steal CSRF tokens, defeating CSRF defenses
- [[Web-Application-Penetration-Test]] — parent MOC
