# Prototype Pollution Gadgets

A gadget is pre-existing, legitimate code that reads a property an application never set — so that once `Object.prototype` is polluted, that code carries the attacker's value into a dangerous operation and converts an inert prototype write into XSS, RCE, or denial of service.

> [!warning] Authorized use only
> Gadget hunting means driving real code paths with attacker-controlled values. On the server this can crash a worker for every user. Test only against systems you own or are explicitly authorized in writing to assess.

Read [[Prototype-Pollution]] for the underlying mechanics before this note.

---

## Overview

Pollution alone is harmless. `Object.prototype.foo = 'bar'` proves a bug exists and does nothing else. The gadget is what supplies impact, and in most real assessments it is the hard part — plenty of applications are pollutable with no reachable gadget at all.

Every gadget shares one shape: **an optional property read from an object that does not define it.**

```javascript
// Each of these falls through to the prototype when the property is absent.
if (options.debug) { /* ... */ }
const url = config.endpoint || '/default';
element.innerHTML = data.html;
fetch('/api', { method: 'POST' });        // every unset option is a candidate
```

That last line is the pattern worth internalising: **an options object passed to any API is a gadget surface**, because the callee reads properties the caller never set. Options bags are everywhere — `fetch`, `child_process`, template engines, sanitiser configuration, ORM query builders — and each one is a place where inherited data becomes behaviour.

The three ingredients, in PortSwigger's vocabulary:

| Ingredient | Question it answers |
| --- | --- |
| **Source** | How does attacker data enter the object graph? |
| **Sink** | What operation performs the recursive write? |
| **Gadget** | What existing code reads the polluted property and does something dangerous with it? |

---

## Why omitted options are read from the prototype

This is the single mechanism behind almost every gadget, and it is worth demonstrating rather than asserting. `Object.defineProperty` takes a *descriptor* — an ordinary object. Any field the caller omits is looked up through the prototype chain like any other property read.

Verified on Node v24.18.0:

```javascript
Object.prototype.value = 'overwritten';
const myObject = { property: 'Existing property value' };
Object.defineProperty(myObject, 'property', { configurable: false, writable: false });
console.log(myObject.property);   // "overwritten"  <-- the descriptor inherited `value`
```

The same applies to `configurable`, which flips a security-relevant default:

```text
descriptor.configurable  baseline = false   polluted = true
```

Applications frequently omit `configurable` precisely to get the safe `false` default. Polluting it makes properties re-definable again, which can undermine sandboxes and freezing-based defences.

This gadget class is documented in Gareth Heyes's PortSwigger Research article *Widespread prototype pollution gadgets* (22 June 2022), which is the reference work for the topic.

---

## How to hunt for a gadget

### 1. Enumerate what the page reads but never sets

The most productive technique is to instrument the prototype and let the application tell you which properties it looks for. Install this **before** application scripts run, then exercise the app normally:

```javascript
// Gadget-discovery probe. Reports every property read that fell through to the prototype.
(function () {
  const seen = new Set();
  const CANDIDATES = [
    'src', 'href', 'url', 'html', 'innerHTML', 'template', 'transport_url',
    'nonce', 'callback', 'hitCallback', 'sequence', 'event_callback',
    'value', 'configurable', 'body', 'method', 'headers', 'shell', 'execArgv', 'env'
  ];
  for (const prop of CANDIDATES) {
    Object.defineProperty(Object.prototype, prop, {
      configurable: true,
      get() {
        if (!seen.has(prop)) {
          seen.add(prop);
          console.log('[gadget candidate] read of inherited "%s"', prop, new Error().stack);
        }
        return undefined;    // return undefined so the app behaves normally
      },
      set(v) {
        Object.defineProperty(this, prop, {
          value: v, writable: true, enumerable: true, configurable: true
        });
      }
    });
  }
})();
```

Returning `undefined` from the getter keeps the application working while the stack trace tells you exactly which file and line reads the property. Every hit is a candidate; the ones whose stack ends near a DOM or process API are the real gadgets.

### 2. Search the source for optional reads

```bash
# Truthiness checks and defaulting on properties — classic gadget shapes
grep -rnE '\|\|\s*[\x27"]|if\s*\(\s*(options|config|opts|settings|params)\.' \
  --include='*.js' . | grep -v node_modules
```

Then read each hit and ask whether the property is ever assigned. If it is only ever *read*, it is a gadget.

### 3. Use DOM Invader

PortSwigger's **DOM Invader**, bundled with [[Burp-Suite]]'s embedded browser, has a dedicated prototype-pollution mode that finds both sources and gadgets automatically. Heyes used it to discover the library gadgets documented below. Use it for breadth, then confirm by hand.

### 4. Read the advisories

For dependencies, the fastest route is often someone else's work: check the package's GitHub Security Advisories and the NVD entry. Prototype pollution is **CWE-1321**.

---

## Documented gadget classes

Each entry below is verified against the cited source. Treat this as a starting map, not a catalogue — gadget surfaces change with every library version, so **always confirm against the specific version in scope**.

### Browser and platform APIs

Documented by Heyes, *Widespread prototype pollution gadgets*:

| API | Polluted property | Effect |
| --- | --- | --- |
| `fetch()` | `body` | Supplies a request body the developer never set: `Object.prototype.body = "foo=bar"; fetch('/', {method:"POST"})` |
| `Object.defineProperty()` | `value` | The descriptor inherits a value, overwriting the intended one (verified above) |
| `Object.defineProperty()` | `configurable` | Flips the safe `false` default to `true`, enabling redefinition |
| `localStorage` / `sessionStorage` | any key | If code uses accessor syntax (`localStorage.foo`) rather than `getItem()`, the read falls through: `Object.prototype.foo = 'bar'; localStorage.foo // "bar"` |

The storage case is a good illustration of how ordinary the requirements are — the gadget is simply "the developer wrote `localStorage.foo` instead of `localStorage.getItem('foo')`".

### Third-party scripts

Also from Heyes's research. These matter disproportionately because the scripts are deployed across enormous numbers of sites:

| Script | Gadget property | Sink |
| --- | --- | --- |
| Google Analytics | `hitCallback` | `setTimeout` |
| Google Tag Manager | `sequence` | `eval` |
| Google Tag Manager | `event_callback` | `setTimeout` |
| Adobe Dynamic Tag Management | `cspNonce` | `innerHTML` |
| Adobe Dynamic Tag Management | `bodyHiddenStyle` | `innerHTML` |
| Adobe Dynamic Tag Management | `trackingServerSecure` | `script.src` |

Heyes demonstrated the Google Tag Manager `sequence` gadget against a WordPress site using a URL of the form `https://es.wordpress.org/patterns/?__proto__%5Bsequence%5D=alert%28document.domain%29-`. The trailing `-` matters: it makes the injected expression concatenate cleanly into the surrounding code that reaches `eval`.

The `cspNonce` entry deserves attention — a gadget that supplies a **CSP nonce** hands the attacker the one value a strict nonce-based policy relies on, turning [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]] from a mitigation into a bypassed control. See [[Content-Security-Policy-Bypass]].

### Node.js core — `child_process`

The classic server-side RCE gadgets, and the clearest example of why version verification is mandatory:

| Property | Function | Effect |
| --- | --- | --- |
| `execArgv` | `fork()` | Injects Node CLI flags such as `--eval=<code>` into the child |
| `shell` | `spawn()`, `exec*()` | Setting `true` routes the command through a shell |
| `env` | any spawn | Combined with `NODE_OPTIONS=--require <file>`, loads attacker-chosen code |

**These are patched in current Node.** Tested directly on **v24.18.0**, all three produced no effect, while an explicit `{shell: true}` worked correctly in the same run — confirming the options are ignored rather than mis-tested. Node now normalises option bags through a null-prototype object:

```javascript
// lib/child_process.js (Node v24.x)
options = { __proto__: null, ...options };
```

The spread copies **own** enumerable properties only, so inherited ones are discarded. Landed via PR #48726 (v20.6.0, v18.18.0, v16.20.2) and completed by PR #53781, commit `47b8779` (v20.17.0, v22.x). Details in [[Server-Side-Prototype-Pollution]].

Fingerprint the runtime before claiming RCE through this route.

### Node.js core — beyond `child_process`

*Silent Spring: Prototype Pollution Leads to Remote Code Execution in Node.js* (Mikhail Shcherbakov, Musard Balliu, Cristian-Alexandru Staicu, USENIX Security 2023) reports **11 universal gadgets** in core Node.js APIs that enable code execution, found with a CodeQL-based multi-label static taint analysis, and **8 manually exploited RCEs** across the NPM CLI, Parse Server, and Rocket.Chat. It is the most systematic survey available and the right starting point when the `child_process` route is closed.

### Library gadgets

Rather than listing library gadgets that may already be patched, verify against the library's own advisory. Historic `lodash` advisories illustrate that the *sink* side is equally ordinary — each verified against NVD:

| CVE | Affected | Function(s) | CVSS v3.1 |
| --- | --- | --- | --- |
| CVE-2018-3721 | lodash before 4.17.5 | `defaultsDeep`, `merge`, `mergeWith` | 6.5 MEDIUM |
| CVE-2019-10744 | lodash before 4.17.12 | `defaultsDeep` (via a `constructor` payload) | 9.1 CRITICAL |
| CVE-2020-8203 | lodash before 4.17.20 | `zipObjectDeep` | 7.4 HIGH |

> [!note] Sinks and gadgets are different things
> The lodash CVEs above are **sinks** — functions that perform the vulnerable recursive write. A gadget is separate code that later *reads* the polluted property. A complete exploit needs both, and they usually live in different packages.

---

## Denial-of-service gadgets

Some gadgets need no sink at all — polluting a property that runtime or framework internals read is enough to break the process. This was observed directly while testing the `Object.defineProperty` gadget above: with `Object.prototype.value` set, Node crashed during lazy loading of an internal stream module.

```text
TypeError: Invalid property descriptor. Cannot both specify accessors and a value
or writable attribute, #<Object>
    at defineProperties (<anonymous>)
    at node:internal/streams/readable:141:1
```

Node's own internals called `ObjectDefineProperties` with descriptors that omitted `value`, inherited the polluted one, and produced a contradictory descriptor. The process died on an unrelated code path.

Common DoS gadget properties:

| Property | Effect |
| --- | --- |
| `then` | Every object becomes a thenable; promise resolution hangs or recurses |
| `value`, `writable`, `get`, `set` | Descriptor objects become self-contradictory; `defineProperty` throws |
| `toString`, `valueOf` set to a non-function | Type coercion throws wherever an object is stringified |
| `length` | Array-like iteration misbehaves |
| `hasOwnProperty` | Guard checks throughout the codebase throw |

Report these; do not demonstrate them against production unless availability testing is explicitly in scope.

---

## Impact

| Gadget class | Impact | Where |
| --- | --- | --- |
| Property reaching `innerHTML` / `script.src` / `srcdoc` | DOM XSS | Client |
| Property reaching `eval` / `Function` / `setTimeout(string)` | Script execution | Client |
| `cspNonce` or sanitiser-config gadget | Security-control bypass | Client |
| `child_process` option gadget | Remote code execution | Server (unpatched Node) |
| Module-loading or `require` gadget | Remote code execution | Server |
| Descriptor or runtime-internal gadget | Denial of service | Both |
| Auth flag such as `isAdmin` | Authorization bypass | Both |

---

## Detection

**For testers.** Separate the two questions and answer them in order — *is it pollutable?* then *is there a gadget?* Prove pollution first with a neutral canary, then hunt:

```javascript
({}).ppTest;   // undefined -> navigate to ?__proto__[ppTest]=polluted -> "polluted"
```

Then run the discovery probe from *How to hunt for a gadget* above, exercise the application, and read the stack traces. Corroborate with DOM Invader.

**For defenders.** The most reliable control is inventory: know which third-party scripts and dependencies your pages load, because most documented gadgets live in code you did not write.

```bash
npm audit
npm ls --all 2>/dev/null | grep -iE 'lodash|merge|extend|clone'
```

Instrument the prototype in staging with the tripwire pattern from [[Client-Side-Prototype-Pollution]] to catch both pollution and gadget reads before they reach production. A [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]] in report-only mode surfaces the *consequence* — unexpected script loads — even when the pollution itself is invisible.

---

## Remediation

Gadget removal is defence in depth. Fix the source and the sink first — but assume both will regress, and make the gadget harmless anyway.

- **Pass null-prototype objects to APIs that take option bags.** This is the specific defence Heyes recommends, and it removes the entire inherited-property surface:

  ```javascript
  const options = { __proto__: null, method: 'POST', body: JSON.stringify(data) };
  fetch('/api', options);

  const descriptor = { __proto__: null, value: v, writable: false };
  Object.defineProperty(target, key, descriptor);
  ```

- **Specify every security-relevant option explicitly.** Do not rely on defaults for `configurable`, `writable`, `shell`, or `env` — an omitted option is a gadget, a stated one is not.
- **Use `Object.hasOwn()` instead of truthiness checks** for optional properties, so a read cannot fall through to the prototype:

  ```javascript
  if (Object.hasOwn(options, 'debug') && options.debug) { /* ... */ }
  ```

- **Use `getItem()` / `setItem()`** for Web Storage rather than property-accessor syntax.
- **Freeze the prototype** at startup — `Object.freeze(Object.prototype)` — which neutralises every gadget at once by making pollution impossible. Test thoroughly, since libraries that extend prototypes will break.
- **Audit third-party scripts.** Analytics and tag-management scripts are the largest documented gadget surface; each one you include is code that reads properties you never set. Load them with Subresource Integrity and remove those you do not need.
- **Deploy [[Trusted-Types]] and a strict [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]]** so a gadget that reaches a DOM sink still cannot execute.

---

## References

- Gareth Heyes, PortSwigger Research — *Widespread prototype pollution gadgets*, 22 June 2022 (source for the browser-API and third-party-script gadgets)
- Gareth Heyes, PortSwigger Research — *Server-side prototype pollution: Black-box detection without the DoS*, 15 February 2023
- Mikhail Shcherbakov, Musard Balliu, Cristian-Alexandru Staicu — *Silent Spring: Prototype Pollution Leads to Remote Code Execution in Node.js*, USENIX Security 2023 (arXiv:2207.11171)
- Olivier Arteau — *Prototype pollution attack in NodeJS application*, NorthSec 2018
- PortSwigger Web Security Academy — *Finding client-side prototype pollution gadgets*; DOM Invader documentation
- Node.js — PR #48726 and PR #53781, `child_process` prototype-pollution hardening
- MDN Web Docs — `Object.defineProperty()`; `Object.hasOwn()`; `Window.localStorage`
- NVD — CVE-2018-3721, CVE-2019-10744, CVE-2020-8203
- MITRE — CWE-1321

---

## Related
- [[Prototype-Pollution]] — the hub note covering prototype mechanics and the dangerous keys.
- [[Client-Side-Prototype-Pollution]] — finding browser sources and escalating a gadget to DOM XSS.
- [[Server-Side-Prototype-Pollution]] — safe detection in Node.js and escalation to RCE.
- [[DOM-Based-Cross-Site-Scripting]] — the sink catalogue that client-side gadgets terminate in.
- [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]] — limits what a successful gadget can load or execute.
- [[Content-Security-Policy-Bypass]] — context for the `cspNonce` gadget class.
- [[Trusted-Types]] — severs the string-to-sink link that DOM gadgets rely on.
- [[Analyzing-JavaScript-Files]] — locating gadget reads in shipped and minified bundles.
- [[Burp-Suite]] — DOM Invader automates gadget discovery.
