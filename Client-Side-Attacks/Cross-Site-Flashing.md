# Cross-Site Flashing

Cross-Site Flashing (XSF) is OWASP's **WSTG-CLNT-08**, the test case for XSS-equivalent vulnerabilities in Adobe Flash (SWF) applets. It is documented here for checklist completeness and legacy-estate assessments only — **Flash Player reached end of life on 31 December 2020**, Adobe blocked Flash content from running in the player from 12 January 2021, and every major browser vendor removed Flash support around the same time. There is no current browser to test this against.

> [!note] Why this note stays honest about scope
> Flash is dead technology. What follows is what WSTG actually documents for this case — real sinks, real tooling, real version behaviour — so that a tester who genuinely meets a `.swf` file in an archived or air-gapped estate has something to work from. It is not a claim that this is live, current tradecraft.

---

## What it was

A SWF applet runs ActionScript inside the browser's Flash plugin, and the plugin exposed a bridge between that ActionScript and the hosting page's JavaScript. XSF exploited that bridge or the applet's own unsafe handling of external input: attacker-controlled data reaching `flashvars` (parameters passed into the SWF via the embedding `<object>`/`<embed>` tags or the SWF's own URL query string), an unsafe navigation call, or the ActionScript-to-JavaScript bridge, could execute JavaScript in the hosting page's origin — functionally equivalent to XSS — or build a convincing phishing overlay out of a trusted SWF.

WSTG names the concrete sinks and unsafe methods to look for in a decompiled SWF:

- **`getURL()`** (ActionScript 2) and **`navigateToURL()`** (ActionScript 3) — if the URL argument is an undefined/attacker-influenced variable rather than a hardcoded string (e.g. `getURL(_root.URI, '_targetFrame')`), a `javascript:` URI in that argument executes in the hosting page's origin.
- **`flash.external.ExternalInterface.call()`** — the static AS2/AS3 bridge for player-to-browser communication; when the called-function name or its arguments are attacker-controlled, they get embedded into the player's generated `__flash__toXML(...)` JavaScript wrapper, which can be turned into an `eval`-style injection.
- **HTML-enabled `TextField`s** (`tf.html = true`) — with attacker-influenced `htmlText`, injected `<a>` tags can carry `javascript:` URIs or invoke `asfunction:` calls into the SWF's own public methods, and `<img>` tags have historically been abused with a trailing `.swf` to slip past the player's own HTML filter.
- Other loading/data sinks WSTG lists: `loadVariables()`, `loadMovie()`/`loadMovieNum()`, `LoadVars.load`/`.send`, `XML.load()`, `Sound.loadSound()`, `NetStream.play()` — any of these taking an attacker-controlled URL can be redirected to load hostile content into the applet's own security sandbox.

## How a tester would actually approach it

WSTG's stated test objective is to **decompile and analyze the application's code**, then **assess sinks, inputs, and unsafe method usages** — this is white-box source review of the SWF's own ActionScript bytecode, not black-box probing, because the vulnerable logic lives inside the compiled applet:

1. **Pull the `.swf` down** from wherever it is hosted (document root, kiosk installation, archived intranet app).
2. **Decompile it.** WSTG names **flare** as the reference free ActionScript 2.0 decompiler (`flare hello.swf` produces a `.flr` output file of readable ActionScript), alongside **Adobe SWF Investigator**, **OWASP SWFIntruder**, **Flasm** (disassembler), and **Swfmill** (SWF↔XML conversion) as the wider toolset WSTG points to. A actively-maintained modern alternative for the same job is **JPEXS Free Flash Decompiler (FFDec)**, which decompiles both AS2 and AS3 back into readable ActionScript source.
3. **Grep the decompiled source for the sink list above.** Confirm whether the argument reaching `getURL`/`navigateToURL`/`ExternalInterface.call` traces back to a `flashvars` entry or a URL query parameter rather than a hardcoded constant.
4. **Confirm FlashVar reachability.** In AS3, FlashVars must be explicitly read via `LoaderInfo(this.root.loaderInfo).parameters`; in AS2, any uninitialized global variable (prefixed `_root`, `_global`, or `_level0`) is implicitly treated as a settable FlashVar and can be overwritten straight from the embedding page's URL — WSTG's own example is a locale-loading routine overridden with an attacker-hosted XML URL.
5. **Trigger it.** For a confirmed sink, host the SWF at a URL you control (or abuse a redirect/social-engineering step to get the victim to load it directly), pass the malicious `flashvars` value, and observe execution in the hosting origin exactly as with any other XSS proof of concept.

## Version behaviour worth knowing before spending time on this

WSTG documents that the ecosystem's own hardening closed off pieces of this over time, independent of the 2020 EOL: the **`asfunction:` protocol** — historically usable in any method taking a URL argument (e.g. `loadMovie(_root.URL)`) to invoke an ActionScript function instead of navigating — was confined to HTML `TextField`s after Flash Player 9 r48, and removed from that context entirely by player release r115. XSS via the HTML-injection `TextField` path stopped working as of Player 9.0.124.0, though GUI-spoofing/phishing via crafted HTML content inside a `TextField` remained possible even after that fix. In practice: an archived SWF's exploitability depends on *which* player version it was built to run under, not just on whether the sink pattern exists in the decompiled source.

## Why it still turns up

Flash's removal from browsers didn't delete the `.swf` files or their embedding markup — they just stopped executing in a standard browser. A tester can still meet this case in:

- **Archived or air-gapped estates** — internal legacy applications, kiosk software, or intranet portals frozen years ago and never migrated off Flash, sometimes still run inside a standalone Flash Player projector or an emulator (e.g. Ruffle) rather than a browser plugin.
- **Thick-client wrappers** — Adobe AIR applications and similar wrappers that bundle their own Flash runtime independent of any browser plugin.
- **Configuration review, not runtime testing** — a leftover `crossdomain.xml`/`clientaccesspolicy.xml` file, or `.swf` files still served from a document root, is a live finding even with no player left to run them; see [[Cross-Domain-Policy-Files]] for that specific, still-relevant surface.

## Remediation

WSTG's own remediation guidance is specific to the open-redirect variant: never accept a complete, attacker-suppliable URL as a FlashVar for a navigation call. Where navigation stays inside the same site, use relative URLs; where an absolute URL is unavoidable, validate it starts with a trusted domain and scheme before it reaches `getURL()`/`navigateToURL()`. More broadly, every sink above needed the same treatment any other injection sink needs: entry-point data must be validated or filtered before it reaches a navigation, HTML-rendering, or `ExternalInterface` call — the underlying bugs were insecure coding practices reachable through Flash's APIs, not defects specific to the Flash Player runtime. None of this is actionable remediation advice today beyond decommissioning the `.swf` content entirely and migrating any surviving functionality to a current stack.

## Related

Anyone who arrived here expecting an active technique is almost certainly looking for one of these instead:

- [[Cross-Site-Scripting(XSS)]] — the modern, browser-native equivalent of the script-execution outcome XSF produced.
- [[Client-Side-Resource-Manipulation]] — the current case for attacker-controlled resource sources (WSTG-CLNT-06), the closest living analogue to a manipulated SWF load.
- [[Open-Redirect-Exploitation]] — covers the open-redirect outcome XSF's `getURL()` abuse produced.
- [[Cross-Domain-Policy-Files]] — the one piece of Flash-era configuration still worth actively checking for on any target.

## References

- OWASP WSTG v4.2 — [Testing for Cross Site Flashing](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/11-Client-side_Testing/08-Testing_for_Cross_Site_Flashing)
- Adobe — Flash Player end-of-life announcement (31 December 2020; content blocked from running 12 January 2021)
- [JPEXS Free Flash Decompiler (FFDec)](https://github.com/jindrapetrik/jpexs-decompiler) — actively maintained AS2/AS3 decompiler for the workflow WSTG describes
