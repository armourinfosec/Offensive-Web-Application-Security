# Trusted Types

Trusted Types is a browser API, driven by two CSP directives, that makes dangerous DOM sinks refuse plain strings outright — so that DOM XSS becomes a type error at the sink rather than a code-review problem spread across an entire codebase.

> [!warning] Authorized use only
> This note is largely defensive, but confirming an enforcement gap still means driving payloads into a live page. Test only against applications you own or have written authorisation to test, and keep proofs of concept to `alert(document.domain)` or a same-origin canary.

---

## Overview

Content Security Policy answers the question *where may code come from?* It has no answer at all to *what did this page's own JavaScript do with attacker-controlled data?* A page can serve a flawless `script-src 'nonce-…' 'strict-dynamic'` policy and still hand `location.hash` to `element.innerHTML`, because that markup is not a *fetch* — it is the page's own trusted script writing to the DOM. Every sink catalogued in [[DOM-Based-Cross-Site-Scripting]] sits in exactly that blind spot.

Trusted Types closes it by changing the *type* the sinks accept. Under enforcement, `element.innerHTML = someString` throws a `TypeError`. The only values the sinks will take are `TrustedHTML`, `TrustedScript`, and `TrustedScriptURL` objects, and the only way to mint one of those is to run a string through a **policy** you explicitly declared.

The security argument is a review-surface argument, stated in the specification's own words:

> Trusted Types limit the scope of the code that can introduce vulnerabilities via injection sinks to the implementation of policies.

Instead of auditing several thousand DOM writes across a large application, you audit the handful of `createPolicy` calls. That is the whole idea. It is also its limit: an insecure policy is still an insecure policy, and the spec says so — "insecure policies can still expose injection sinks to untrusted data."

---

## The three types and the sinks they guard

The spec groups sinks by capability, and enforcement of the DOM XSS group is controlled by the sink-group name `'script'`. It defines the group informally as anything that "evaluates an input string value in a way that could result in DOM XSS if that value is untrusted", covering both direct code execution and HTML parsing (because "HTML parsers can create arbitrary elements, including scripts, and set arbitrary attributes").

| Type | Guards | Representative sinks |
| --- | --- | --- |
| `TrustedHTML` | Strings parsed as HTML and inserted into a document | `Element.innerHTML`, `Element.outerHTML`, `ShadowRoot.innerHTML`, `Element.insertAdjacentHTML()`, `Element.setHTMLUnsafe()`, `ShadowRoot.setHTMLUnsafe()`, `document.write()` / `writeln()`, `HTMLIFrameElement.srcdoc`, `Range.createContextualFragment()`, `DOMParser.parseFromString()` |
| `TrustedScript` | Strings evaluated as code | `eval()`, `new Function()`, string-valued `setTimeout()` / `setInterval()`, `HTMLScriptElement.text` / `.textContent` / `.innerText` |
| `TrustedScriptURL` | URLs from which code is loaded | `HTMLScriptElement.src`, `SVGScriptElement.href`, `Worker()`, `SharedWorker()`, `importScripts()`, `ServiceWorkerContainer.register()` |

`Element.setAttribute()` and `setAttributeNS()` are also guarded, with the required type resolved per attribute — which is why the factory exposes `getAttributeType()` and `getPropertyType()` for code that needs to decide dynamically.

---

## Turning it on

Two directives, both delivered through CSP.

```http
Content-Security-Policy: require-trusted-types-for 'script'; trusted-types app-sanitizer
```

**`require-trusted-types-for`** switches enforcement on. `'script'` is the only defined value; it names the DOM XSS sink group. With it set, passing a plain string to any guarded sink throws a `TypeError`.

**`trusted-types`** is the allowlist of policy *names*. Its accepted forms, per MDN:

```http
Content-Security-Policy: trusted-types;
Content-Security-Policy: trusted-types 'none';
Content-Security-Policy: trusted-types app-sanitizer;
Content-Security-Policy: trusted-types app-sanitizer legacy-bridge 'allow-duplicates';
```

- A policy name may contain alphanumerics and `-#=_/@.%`.
- `*` allows any unique policy name — convenient, and a meaningful weakening, since an attacker who already has script execution can then create their own permissive policy.
- `'allow-duplicates'` permits reusing a name that has already been taken. Without it, a second `createPolicy('foo', …)` throws and fires a `SecurityPolicyViolationEvent`, which is the property that stops an injected script from silently shadowing your sanitiser.
- `trusted-types` with no value, or `'none'`, forbids creating any policy at all — useful for a page that legitimately never touches a guarded sink.

Both directives can be delivered in a `<meta>` element, but note that `Content-Security-Policy-Report-Only` **cannot** — so a report-only rollout has to be done with a real response header.

They compose with a Strict CSP rather than replacing it:

```http
Content-Security-Policy:
  script-src 'nonce-r4nd0mBase64==' 'strict-dynamic' https:;
  object-src 'none';
  base-uri 'none';
  require-trusted-types-for 'script';
  trusted-types app-sanitizer;
  report-to csp-endpoint
```

---

## Creating a policy

A policy is a named object with up to three transformation functions. Whatever those functions return becomes trusted — so the policy *is* your security boundary.

```html
<!doctype html>
<html>
  <head>
    <meta http-equiv="Content-Security-Policy"
          content="require-trusted-types-for 'script'; trusted-types app-sanitizer">
    <script src="/vendor/purify.min.js"></script>
  </head>
  <body>
    <div id="out"></div>

    <script>
      // Feature-detect: the API is absent in browsers that do not implement it,
      // and referencing `trustedTypes` unguarded throws a ReferenceError.
      const escapeHTML = (s) => String(s)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;')
        .replace(/>/g, '&gt;').replace(/"/g, '&quot;');

      const policy = (typeof trustedTypes !== 'undefined')
        ? trustedTypes.createPolicy('app-sanitizer', {
            // Sanitise, do not merely escape, when real markup must survive.
            createHTML: (input) =>
              DOMPurify.sanitize(input, { RETURN_TRUSTED_TYPE: false, TRUSTED_TYPES_POLICY: null }),

            // Refuse the script sinks entirely. An application that needs
            // neither eval() nor dynamic script URLs should say so.
            createScript: () => { throw new TypeError('createScript is not permitted'); },
            createScriptURL: (url) => {
              const u = new URL(url, location.origin);
              if (u.origin !== location.origin) throw new TypeError('cross-origin script URL: ' + u);
              return u.href;
            }
          })
        : { createHTML: escapeHTML };   // graceful degradation, still safe

      const dirty = new URLSearchParams(location.search).get('bio') ?? '';

      // Allowed: the sink receives a TrustedHTML.
      document.getElementById('out').innerHTML = policy.createHTML(dirty);

      // Blocked under enforcement: TypeError, plus a CSP violation report.
      // document.getElementById('out').innerHTML = dirty;
    </script>
  </body>
</html>
```

Points that matter in review:

- **Omitting a callback is a deny.** A policy with only `createHTML` cannot mint `TrustedScript` or `TrustedScriptURL` at all; calling those throws. Omission is the strongest available setting — prefer it to a permissive stub.
- **`createHTML: (s) => s` destroys the entire benefit.** So does `createScript: (s) => s`. These identity policies are common in half-finished migrations and are the first thing to grep for.
- **The spec warns against global state.** "All objects that may alter security decisions a policy makes effectively become the policy, and should be guarded and reviewed together." A policy that consults a config object which [[Prototype-Pollution]] can reach is not self-contained.
- **DOMPurify integration has two sharp edges.** Inside `createHTML` you must pass `RETURN_TRUSTED_TYPE: false`, because `createHTML` is required to return a plain string. And DOMPurify will otherwise try to create its own internal policy named `dompurify`, which a strict `trusted-types app-sanitizer` allowlist blocks — pass `TRUSTED_TYPES_POLICY: null` to suppress that, or add `dompurify` to the allowlist.

The factory also exposes helpers worth knowing during assessment: `trustedTypes.defaultPolicy`, `trustedTypes.emptyHTML`, `trustedTypes.emptyScript`, `trustedTypes.getAttributeType()`, `trustedTypes.getPropertyType()`, and the guards `isHTML()`, `isScript()`, `isScriptURL()`.

---

## The default policy: a legacy bridge, not a destination

A policy literally named `default` is invoked automatically whenever a plain string reaches a guarded sink, instead of the call throwing.

```javascript
trustedTypes.createPolicy('default', {
  createHTML(value) {
    console.warn('Unrefactored sink reached; please fix the call site.', value.slice(0, 120));
    return DOMPurify.sanitize(value, { RETURN_TRUSTED_TYPE: false, TRUSTED_TYPES_POLICY: null });
  }
  // No createScript / createScriptURL: those sinks keep throwing.
});
```

This makes an enormous legacy codebase adoptable in one step, and MDN is explicit that it is "recommended only for transitioning legacy code". Note the asymmetry deliberately built into the example: HTML gets sanitised, while the script sinks are left to throw. That is the right default-policy shape — it is the pattern the Cure53 **DOMFortify** project packages, installing a DOMPurify-backed `default` policy across a whole document while refusing `eval` and `script.src` outright.

The risk is obvious once stated: with a permissive `default` policy, **nothing throws any more**, and the enforcement signal you were relying on disappears. Treat a `default` policy as scaffolding with a removal date, log every call site it catches, and refactor them away.

---

## Report-only rollout

Trusted Types adopts CSP's reporting machinery, so the rollout is the same three-stage process as any CSP change.

**Stage 1 — observe.** Enforce nothing; collect the sinks your application actually hits.

```http
Reporting-Endpoints: csp-endpoint="https://reports.example.com/csp"
Content-Security-Policy-Report-Only: require-trusted-types-for 'script'; trusted-types app-sanitizer; report-to csp-endpoint
```

Watch violations locally at the same time:

```javascript
document.addEventListener('securitypolicyviolation', (e) => {
  if (e.effectiveDirective !== 'require-trusted-types-for' &&
      e.effectiveDirective !== 'trusted-types') return;
  console.warn('TT violation', {
    directive: e.effectiveDirective,
    blocked:   e.blockedURI,     // the sink name for TT violations
    sample:    e.sample,         // trimmed payload
    file:      e.sourceFile,
    line:      e.lineNumber
  });
});
```

The spec caps the disclosure: violation reports "would include the trimmed-down payload passed to the injection sink (40 characters, including the sink name)". That is enough to identify the sink and not much else — expect to correlate with `sourceFile` and `lineNumber` rather than reading the payload.

**Stage 2 — refactor.** Convert each reported call site. Most of them do not need a policy at all:

```javascript
// Before                                    // After — no Trusted Type needed
el.innerHTML = name;                         el.textContent = name;
el.innerHTML = '<a href="' + u + '">go</a>'; const a = document.createElement('a');
                                             a.href = u; a.textContent = 'go'; el.replaceChildren(a);
setTimeout('refresh()', 1000);               setTimeout(refresh, 1000);
s.src = '/modules/' + mod + '.js';           s.src = MODULES[mod];  // fixed allowlist lookup
```

Route only the cases that genuinely need to emit markup through `policy.createHTML()`.

**Stage 3 — enforce.** Change the header name and keep the reporting endpoint attached.

```http
Content-Security-Policy: require-trusted-types-for 'script'; trusted-types app-sanitizer; report-to csp-endpoint
```

> [!tip] Run report-only against the whole traffic mix, not a smoke test
> Trusted Types violations surface in rarely-exercised code — an error handler, a print view, a third-party widget that only loads for logged-in users. A day of synthetic testing will not find what a full release cycle of real traffic finds.

---

## Browser support

State this accurately, because it changed recently. According to MDN's browser-compatibility data for `TrustedTypePolicyFactory` and for the `require-trusted-types-for` and `trusted-types` CSP directives:

| Browser | First version with Trusted Types |
| --- | --- |
| Chrome | 83 |
| Edge | 83 (mirrors Chrome) |
| Opera | mirrors Chrome |
| Firefox | 148 |
| Safari (macOS) | 26 |
| Chrome Android / Safari iOS / Firefox Android | mirror their desktop counterparts |

MDN marks the Trusted Types API as **Baseline: Newly available since February 2026** — meaning it now works across the latest versions of the major engines, but not necessarily across the versions your users are still running. The API is also available in Web Workers.

Two practical consequences:

1. **Browsers that do not implement it ignore both directives silently.** There is no error, no report, no fallback. Trusted Types is therefore a layer *on top of* a Strict CSP and correct output handling, never a replacement for either — a user on an older browser gets exactly the protection your code had before.
2. **Feature-detect before touching the API.** `trustedTypes` is undefined in unsupporting browsers, and referencing it bare throws a `ReferenceError`. Guard with `typeof trustedTypes !== 'undefined'` and degrade to an escaping or sanitising path, as in the policy example above.

---

## Where Trusted Types does not help

| Gap | Why | Where to look |
| --- | --- | --- |
| An identity policy (`createHTML: s => s`) | The policy is the boundary; a pass-through boundary is no boundary | Grep every `createPolicy` body |
| `trusted-types *` | Any script that runs can mint its own permissive policy | Read the directive value, not just its presence |
| A permissive `default` policy | Nothing throws; enforcement becomes advisory | Search for `createPolicy('default'` |
| Script gadgets | A gadget reacts to *benign* DOM content — a `data-` attribute, a class name — that never passes through a sink. The spec calls this out directly: Trusted Types "should not be treated as a mechanism for guarding all DOM tree creation" | [[Prototype-Pollution-Gadgets]], [[DOM-Clobbering]] |
| Prototype pollution reaching the policy | A policy that reads mutable global config "effectively becomes" that config | [[Client-Side-Prototype-Pollution]] |
| Reflected and stored XSS from the server | Server-rendered markup never touches a DOM sink | [[XSS-Vulnerable-Code-Analysis]] |
| `javascript:` navigation via `location` assignment | Guarded as a navigation sink, but `href` assignment paths in old code are a common miss during rollout | [[DOM-Based-Cross-Site-Scripting]] |
| Extensions, add-ons, bookmarklets | Spec: enforcement "SHOULD NOT interfere" with them; they can pass strings to sinks | — |

---

## Impact

Trusted Types is a control, so rate the *absence or misconfiguration* of it, and rate it as an aggravating or mitigating factor on a DOM XSS finding rather than a vulnerability on its own.

| Observed state | Effect on a DOM XSS finding | Severity contribution |
| --- | --- | --- |
| No Trusted Types, sinks fed from DOM sources | Baseline; the sink flaw is the finding | Per the XSS itself |
| Report-only only | No enforcement whatsoever; frequently mis-triaged as protected | None — treat as absent |
| Enforced, `trusted-types *` | An attacker with any execution creates a permissive policy | Low mitigation |
| Enforced with an identity `createHTML` | Sinks accept anything the policy is handed | None |
| Enforced with a permissive `default` policy | Legacy sinks silently sanitise or silently pass; depends entirely on the callback | Variable — read the callback |
| Enforced, strict policy, `createScript`/`createScriptURL` omitted | Direct string-to-sink DOM XSS is closed; gadget and server-side routes remain | Strong mitigation |
| Enforced strict policy plus Strict CSP plus correct encoding | Layered; a single flaw in any one layer no longer yields execution | Strongest realistic posture |
| Policy reads mutable global state | Prototype pollution converts a strict policy into a permissive one | Reopens the class |

---

## Detection

**1. Check the headers, both variants, on the route that matters.**

```bash
curl -sD - -o /dev/null https://target.example.com/app \
  | grep -iE '^content-security-policy(-report-only)?:' \
  | tr ';' '\n' | grep -iE 'trusted-types|require-trusted-types-for'
```

An enforcing `require-trusted-types-for 'script'` on the enforcing header is the only state that counts. A report-only header alone means no enforcement.

**2. Check `<meta>` delivery too** — a single-page app may set it in the document rather than a header:

```bash
curl -s https://target.example.com/app \
  | grep -io '<meta[^>]*trusted-types[^>]*>'
```

**3. Read the allowlist value, not just its presence.** `trusted-types *` and a long list of names are both weakenings. `'allow-duplicates'` means an injected script can re-register an existing policy name.

**4. Enumerate the policies from the browser console.**

```javascript
// Do the sinks refuse strings?
try { document.createElement('div').innerHTML = 'x'; console.log('NOT enforced'); }
catch (e) { console.log('enforced:', e.constructor.name); }   // TypeError

// Is there a default policy, and what does it do?
console.log(trustedTypes.defaultPolicy);
console.log(trustedTypes.defaultPolicy?.createHTML?.toString());
```

**5. Grep the client bundles for weak policies.** This is where the real findings are.

```bash
grep -rnE "createPolicy\s*\(" ./static/js/ ./dist/
grep -rnE "createPolicy\s*\(\s*['\"]default['\"]" ./static/js/
grep -rnE "createHTML\s*:\s*\(?[A-Za-z_$]+\)?\s*=>\s*[A-Za-z_$]+\s*[,}]" ./static/js/   # identity policy
grep -rnE "createScript(URL)?\s*:" ./static/js/
```

**6. Confirm the enforcement gap the way an attacker would.** If a policy is enforced but you suspect a specific sink is being fed through `policy.createHTML()` without real sanitisation, drive a canary through the corresponding source and read the resulting DOM — the method in [[DOM-Based-Cross-Site-Scripting]] is unchanged; only the failure mode differs. Under enforcement, a blocked attempt produces a `TypeError` in the console and a violation whose `blockedURI` names the sink, which is itself useful information.

**7. Watch for the DOMPurify policy-name collision.** A console warning of the form `TrustedTypes policy dompurify could not be created` means the page loads DOMPurify under a `trusted-types` allowlist that does not include `dompurify`. Sanitisation may be silently failing.

---

## Remediation

- **Enforce it.** `Content-Security-Policy: require-trusted-types-for 'script'; trusted-types <your-policy-name>` on the enforcing header, alongside — not instead of — a Strict CSP (`script-src 'nonce-…' 'strict-dynamic'; object-src 'none'; base-uri 'none'`). See [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]].
- **Name your policies explicitly.** Avoid `trusted-types *`, and avoid `'allow-duplicates'` unless a build constraint genuinely forces it. A closed name list is what prevents an injected script from shadowing your sanitiser.
- **Omit the callbacks you do not need.** An application with no legitimate `eval()` should define no `createScript`. Omission denies; a stub that returns its input permits.
- **Make `createHTML` sanitise, not escape-by-hand.** Use a maintained sanitiser — DOMPurify with `RETURN_TRUSTED_TYPE: false` and `TRUSTED_TYPES_POLICY: null` inside your own `createHTML`.
- **Validate `createScriptURL` against a fixed allowlist**, never by prefix concatenation. `'/modules/' + name` is defeated by an absolute URL — the same failure as in [[Client-Side-Path-Traversal]].
- **Keep policies self-contained.** No mutable globals, no config objects reachable by [[Client-Side-Prototype-Pollution]], no imports whose behaviour can change at runtime. The spec's rule: anything that can alter a policy's decision is part of the policy and must be reviewed with it.
- **Treat a `default` policy as temporary.** Log every call site it absorbs, refactor them, then delete it. Never let it mint `TrustedScript` or `TrustedScriptURL`.
- **Roll out via report-only** with `Reporting-Endpoints` and `report-to` attached, over a full release cycle of real traffic, before flipping the header name.
- **Escape violation report data before rendering it.** CSP3 §7.5 states plainly that the `sample` property is a completely attacker-controlled string; a reporting dashboard that renders it raw is itself an XSS target.
- **Do not stop fixing sinks.** Trusted Types shrinks the review surface to your policies; it does not make `innerHTML` safe. Contextual encoding, `textContent`, and DOM construction remain the primary fix — see [[Cross-Site-Scripting(XSS)]].

---

## References

- [MDN — Trusted Types API](https://developer.mozilla.org/en-US/docs/Web/API/Trusted_Types_API) — API overview and browser compatibility (Baseline: Newly available since February 2026).
- [MDN — `Content-Security-Policy: require-trusted-types-for`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/require-trusted-types-for)
- [MDN — `Content-Security-Policy: trusted-types`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/trusted-types)
- [MDN — `TrustedTypePolicyFactory`](https://developer.mozilla.org/en-US/docs/Web/API/TrustedTypePolicyFactory)
- [W3C WebAppSec — Trusted Types specification](https://w3c.github.io/trusted-types/dist/spec/) — injection sink groups (§2.1), default policy (§2.3.4), script gadgets (§5.3), best practices for policy design (§5.4), report payload trimming (§6).
- [W3C — Content Security Policy Level 3](https://www.w3.org/TR/CSP3/) — how the two directives integrate with CSP and its reporting mechanism.
- [web.dev — Prevent DOM-based cross-site scripting vulnerabilities with Trusted Types](https://web.dev/articles/trusted-types)
- [Cure53 DOMPurify — Trusted Types integration](https://github.com/cure53/DOMPurify#what-about-dompurify-and-trusted-types)
- [Cure53 DOMFortify — document-wide Trusted Types default policy](https://github.com/cure53/DOMFortify)
- [OWASP Cheat Sheet — DOM based XSS Prevention](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)

---

## Related

- [[DOM-Based-Cross-Site-Scripting]] — the sink-and-source catalogue Trusted Types exists to guard; read it first.
- [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]] — the header that delivers both directives, and the Strict CSP that Trusted Types layers on top of.
- [[Content-Security-Policy-Bypass]] — what an attacker does when only the CSP half of the defence is present.
- [[Cross-Site-Scripting(XSS)]] — the class as a whole, and the encoding fixes that remain the primary remediation.
- [[Client-Side-Prototype-Pollution]] — the fastest route to turning a strict policy into a permissive one.
- [[Prototype-Pollution-Gadgets]] — script gadgets the spec explicitly says Trusted Types does not cover.
- [[DOM-Clobbering]] — another gadget class that reaches execution without passing through a guarded sink.
- [[Client-Side-Path-Traversal]] — the prefix-concatenation mistake that also breaks `createScriptURL` validation.
- [[XSS-Vulnerable-Code-Analysis]] — the server-side half of the problem, which Trusted Types does not touch at all.
