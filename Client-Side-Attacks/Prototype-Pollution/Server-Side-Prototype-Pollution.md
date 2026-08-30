# Server-Side Prototype Pollution

Server-side prototype pollution (SSPP) is the same prototype-chain flaw executed inside a Node.js process, where the pollution persists for the lifetime of the worker, affects every subsequent request from every user, and can escalate from a JSON request body to remote code execution.

> [!warning] Authorized use only
> SSPP testing carries real risk of production impact. A careless probe can break authentication, corrupt responses, or hang the worker for **all users** until an operator restarts it. Test only with explicit written authorization, agree a rollback and restart procedure with the operations team beforehand, and prefer a staging environment. The non-destructive techniques in this note exist precisely because the obvious ones are dangerous.

Read [[Prototype-Pollution]] first for the prototype-chain mechanics — this note assumes them.

---

## Overview

The mechanism is identical to the client-side variant: attacker-controlled keys reach a recursive merge, clone, or path-set, and the traversal descends through `__proto__` or `constructor.prototype` onto the shared `Object.prototype`. What changes is everything around it — pollution lasts until **process restart** rather than page reload, affects every request on that worker rather than one tab, and is observable only through HTTP responses. A failed probe costs an outage rather than a refresh. The full comparison is in [[Prototype-Pollution]].

The vulnerable pattern is mundane. Any endpoint that merges a request body into a defaults or options object is a candidate:

```javascript
// vulnerable-endpoint.js  — Express
const express = require('express');
const app = express();
app.use(express.json());

function merge(target, source) {
  for (const key in source) {
    if (typeof source[key] === 'object' && source[key] !== null) {
      if (!target[key]) target[key] = {};
      merge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

const DEFAULTS = { theme: 'light', pageSize: 20 };

app.post('/api/preferences', (req, res) => {
  const prefs = merge({ ...DEFAULTS }, req.body);   // <-- SINK
  res.json(prefs);
});

app.listen(3000);
```

```http
POST /api/preferences HTTP/1.1
Host: target
Content-Type: application/json

{"theme":"dark","__proto__":{"polluted":"yes"}}
```

After that single request, every plain object created anywhere in the process inherits `polluted` — including framework internals, ORM option bags, and template contexts.

---

## Why it is hard to detect

Client-side, you read `({}).ppTest` in the console and you are done. Server-side there is no console, no debugger, and no DOM. The application will usually respond to a successful pollution attempt exactly as it responds to a failed one, because the property you injected is not one anything reads. **Absence of an observable change is not evidence of absence of the bug.**

Three constraints define the problem:

1. **No direct read-back.** You cannot ask the server what `Object.prototype` contains.
2. **Persistence cuts both ways.** Pollution survives to the next request — which is what makes detection possible at all — but it also means mistakes are not self-healing.
3. **Naive probes cause denial of service.** This is the central hazard, and it is why the technique below exists.

Gareth Heyes framed the problem and its solution in PortSwigger Research's *Server-side prototype pollution: Black-box detection without the DoS* (15 February 2023). His observation: modifications to global prototypes persist for the lifetime of the Node process, so unlike client-side pollution — where a refresh clears the changes — server-side pollution can semi-permanently break functionality or shut the process down entirely, affecting all users until a restart.

Concretely, polluting a property that framework code reads on every request is a live grenade. Injecting a `status` or `body` property, or a `then` property (which makes every object look like a thenable and can hang promise resolution), can take the application down. **Never fuzz random property names against a production Node server.**

---

## Property shadowing — safe detection

The technique that makes SSPP testable is **property shadowing**: instead of inventing a property name and hoping something reads it, pollute a property that the framework *already reads* and whose effect on the response is **visible but harmless**. You then look for a subtle, reversible change in server behaviour.

The framing and the specific safe properties below are from Heyes's PortSwigger research cited above.

### Technique 1 — `json spaces` (Express)

Express reads a `json spaces` setting to decide how to indent JSON responses. Polluting it changes only whitespace, which is about as harmless as an observable side effect gets.

```http
POST /api/preferences HTTP/1.1
Content-Type: application/json

{"__proto__":{"json spaces":10}}
```

Then issue any request returning JSON. If the response is suddenly indented with ten spaces, pollution succeeded:

```json
{
          "theme": "light",
          "pageSize": 20
}
```

Clean up by setting it back:

```json
{"__proto__":{"json spaces":0}}
```

### Technique 2 — `exposedHeaders` (CORS middleware)

If the application uses CORS middleware, polluting `exposedHeaders` surfaces directly in a response header:

```http
POST /api/preferences HTTP/1.1
Content-Type: application/json

{"__proto__":{"exposedHeaders":["x-pp-canary"]}}
```

Look for `Access-Control-Expose-Headers: x-pp-canary` on a subsequent response. This affects only header advertisement, not access control. See [[Cross-Origin-Resource-Sharing-(CORS)]].

### Technique 3 — `status` on an error path

Polluting `status` changes the HTTP status code returned when the application produces an error. Choose an obscure code so you can distinguish your effect from anything real:

```http
POST /api/preferences HTTP/1.1
Content-Type: application/json

{"__proto__":{"status":510}}
```

Then trigger a normal error (request a nonexistent route). A `510 Not Extended` where you expected `404` confirms pollution. This is more intrusive than the first two — it alters error responses for all users — so restore it promptly.

### Technique 4 — OPTIONS response

Polluting a `head` property can remove `HEAD` from the methods advertised in an `OPTIONS` response, giving a quiet differential signal in the `Allow` header.

### Technique 5 — Out-of-band via `NODE_OPTIONS`

Where the target can spawn a child process, polluting `NODE_OPTIONS` with `--inspect=<your-collaborator-domain>` triggers a DNS lookup, confirming exploitation out of band. This is a **strong** signal because it proves the option bag reaches process spawning — the same path that leads to RCE. It requires an OAST collaborator such as Burp Collaborator, and depends on the Node version's hardening state (see below).

### General method

1. Establish a **baseline** — capture normal responses before touching anything.
2. Send the pollution request.
3. Re-issue the baseline request and diff. Pollution is proved by the *difference*, not by the pollution request's own response.
4. **Restore** the polluted property to its original value.
5. Record every property you touched, so an operator can restart the worker if needed.

> [!note] Load balancers and worker pools
> Pollution affects only the worker that processed your request. Behind a load balancer or Node cluster, a follow-up request may hit a clean worker and appear to disprove the finding. Send several confirmation requests, and where possible pin the connection (`Connection: keep-alive`) to stay on one worker.

---

## Escalation to RCE

The historically documented path from SSPP to code execution runs through **`child_process` option bags**. Node's `child_process` functions accept an options object; if the application calls them without explicitly setting every option, unset options are read from the object — and a polluted `Object.prototype` supplies them.

The three classic gadgets:

| Polluted option | Function | Effect |
| --- | --- | --- |
| `execArgv` | `fork()` | Injects Node CLI arguments such as `--eval=<code>` into the child |
| `shell` | `spawn()`, `exec*()` | Setting it `true` makes the command string be interpreted by a shell |
| `env` (with `NODE_OPTIONS`) | any spawn | `--require /path/to/file` loads attacker-chosen code into the child |

Illustrating the `execArgv` shape:

```javascript
// Gadget: the application forks a worker without specifying execArgv
Object.prototype.execArgv = ['--eval=require("child_process").execSync("id")'];
require('child_process').fork('./worker.js', [], {});
```

### Version dependence — verify before you claim it

**These gadgets do not work on current Node.js.** Tested directly on **Node v24.18.0**, all three failed:

```text
A: execArgv gadget      -> no effect
B: shell:true gadget    -> no effect
C: env/NODE_OPTIONS     -> no effect
```

The test harness was validated in the same run — an *explicit* `{shell: true}` worked correctly, while the inherited property produced `ENOENT` (Node tried to execute the literal filename). So the options are genuinely being ignored, not mis-tested.

The cause is deliberate hardening. Node's `child_process` entry points now normalise their options through a null-prototype object, which copies only **own** enumerable properties and discards inherited ones:

```javascript
// lib/child_process.js (Node v24.x)
options = { __proto__: null, ...options };                  // normalizeSpawnArguments
options = { __proto__: null, ...options, shell: false };    // fork
```

This landed in two stages:

- **PR #48726** (LiviaMedeiros) — *child_process: harden against prototype pollution*, merged July 2023, released in **v20.6.0, v18.18.0, and v16.20.2**.
- **PR #53781** (Liran Tal) — *child_process: fix incomplete prototype pollution hardening*, commit `47b8779`, July 2024, covering cases the first pass missed in `spawn()`, `spawnSync()`, and `execFileSync()`. Backported to **v20.17.0** and the v22.x line.

Note the framing in the second PR: this was *not* treated as a security fix, because the Node.js threat model does not recognise prototype pollution as a vulnerability in the runtime itself. Hardening is defence in depth; the vulnerability remains the application's merge.

**The practical consequence for testing:** always fingerprint the runtime before asserting RCE. On a patched Node, `child_process` gadgets are dead and you must find a gadget in the *application's own* code or its dependencies — of which there are many, since the hardening covers only Node's own option handling. See [[Prototype-Pollution-Gadgets]].

Beyond `child_process`, the academic reference is *Silent Spring: Prototype Pollution Leads to Remote Code Execution in Node.js* by Mikhail Shcherbakov, Musard Balliu, and Cristian-Alexandru Staicu (USENIX Security 2023). Using a CodeQL-based static taint analysis, they identified **11 universal gadgets** in core Node.js APIs enabling code execution and manually exploited **8 RCE vulnerabilities** across the NPM CLI, Parse Server, and Rocket.Chat. That paper is the best map of the gadget landscape beyond the obvious `child_process` route.

---

## Denial of service

DoS is the easiest impact to achieve and the one you are most likely to cause **by accident**. Polluting `then` makes every object a "thenable" and can hang promise resolution; `toString` or `valueOf` set to a non-function makes type coercion throw; `status`, `body`, or `headers` breaks response construction for every request; `hasOwnProperty` breaks guard checks everywhere. The full table, including descriptor properties that crash Node's own internals, is in [[Prototype-Pollution-Gadgets]].

Because these persist until restart, a single request can degrade a worker indefinitely. Treat DoS as a **finding to report, not a payload to demonstrate**, unless your rules of engagement explicitly permit availability testing.

---

## Impact

| Impact | Mechanism | Notes |
| --- | --- | --- |
| Remote code execution | Polluted options reach process spawning or module loading | Depends on Node version and available gadgets |
| Authorization bypass | `if (user.isAdmin)` succeeds on objects lacking that own property | Often the highest-value, lowest-effort impact |
| Persistent cross-user compromise | Pollution outlives the request | Distinguishes SSPP from most web bugs |
| Denial of service | Polluting a per-request property | Trivially achievable; hazardous to demonstrate |
| Business-logic tampering | Polluted defaults alter prices, limits, roles | Varies with the application |
| Server-side XSS / SSTI | Polluted template option or fragment | Chains into [[Server-Side-Template-Injection(SSTI)]] |

---

## Detection

**For testers** — safe black-box workflow:

1. Enumerate endpoints accepting JSON bodies, especially those merging input into settings, profiles, or preferences.
2. For each, send `{"__proto__":{"json spaces":10}}` and re-issue a baseline JSON request, diffing whitespace.
3. If that fails, try `exposedHeaders`, then `status` on an error path.
4. Test both key spellings — `__proto__` and `constructor.prototype` — since partial fixes commonly block only the first.
5. Restore every property you set, and note them in the report.

Test both encodings, because parsers differ in which they honour:

```json
{"__proto__": {"json spaces": 10}}
{"constructor": {"prototype": {"json spaces": 10}}}
```

**Tooling.** PortSwigger ships a *Server-Side Prototype Pollution Scanner* extension for [[Burp-Suite]] implementing these safe techniques. Confirm findings by hand before reporting.

**For defenders — static review:**

```bash
grep -rnE '\b(merge|mergeDeep|deepMerge|extend|deepExtend|defaultsDeep|cloneDeep|setWith|zipObjectDeep)\s*\(' \
  --include='*.js' --include='*.ts' . | grep -v node_modules
```

For each hit, determine whether request data can reach the key path. Also audit dependencies — prototype pollution is **CWE-1321**:

```bash
npm audit
npm ls lodash
```

**Runtime instrumentation.** A tripwire on the prototype gives high-fidelity alerting. Apply the reporting pattern from [[Client-Side-Prototype-Pollution]], preloaded ahead of application code (`node -r ./tripwire.js app.js`) and watching server-relevant names — `isAdmin`, `shell`, `execArgv`, `env`, `status`, `then`, `json spaces` — logging the stack trace on each write.

Log-side signals: request bodies containing `__proto__`, `constructor`, or `prototype`; unexplained changes in response formatting or status codes; and workers whose behaviour diverges from their peers.

---

## Remediation

- **Validate request bodies against a strict schema** before any merge. This is the single most effective control for JSON APIs — with `additionalProperties: false`, unexpected keys never reach application logic:

  ```javascript
  const Ajv = require('ajv');
  const ajv = new Ajv();
  const validate = ajv.compile({
    type: 'object',
    properties: { theme: { type: 'string' }, pageSize: { type: 'integer' } },
    additionalProperties: false      // rejects __proto__ and everything else unexpected
  });

  app.post('/api/preferences', (req, res) => {
    if (!validate(req.body)) return res.status(400).json({ error: 'invalid body' });
    res.json(Object.assign({ ...DEFAULTS }, req.body));
  });
  ```

- **Guard the recursive write.** Block `__proto__`, `constructor`, and `prototype`, and iterate own keys with `Object.keys()` rather than `for...in`. See the `safeMerge` implementation in [[Prototype-Pollution]].
- **Prefer a shallow merge** (`Object.assign`, spread) where deep merging is not genuinely required — neither descends into nested keys, so neither can pollute.
- **Use `Object.create(null)` or `Map`** for objects built from untrusted keys, and **normalise your own option bags** the way Node does — `{ __proto__: null, ...options }` — before passing them to sensitive APIs.
- **Freeze the prototype at startup** — `Object.freeze(Object.prototype)` blocks both the `__proto__` and `constructor.prototype` routes (verified). Test thoroughly; libraries that extend prototypes will break, and in non-strict mode the blocked write fails silently.
- **Run with `node --disable-proto=throw app.js`.** This closes only the `__proto__` spelling; `constructor.prototype` payloads are unaffected. One layer, not a fix.
- **Keep Node current.** The `child_process` hardening described above requires at least v20.17.0, v22.6.0, or v24.x for full coverage; older lines retain the classic gadgets.
- **Restart workers after confirmed pollution.** Pollution is not self-healing, so incident response must include recycling affected processes.

---

## References

- Gareth Heyes, PortSwigger Research — *Server-side prototype pollution: Black-box detection without the DoS*, 15 February 2023 (source of the property-shadowing techniques)
- Mikhail Shcherbakov, Musard Balliu, Cristian-Alexandru Staicu — *Silent Spring: Prototype Pollution Leads to Remote Code Execution in Node.js*, USENIX Security 2023 (arXiv:2207.11171)
- Olivier Arteau — *Prototype pollution attack in NodeJS application*, NorthSec 2018
- Node.js — PR #48726 *child_process: harden against prototype pollution* (v20.6.0, v18.18.0, v16.20.2); PR #53781 *child_process: fix incomplete prototype pollution hardening*, commit `47b8779` (v20.17.0, v22.x)
- Node.js documentation — `child_process`; `--disable-proto` CLI option; Node.js security threat model
- PortSwigger — Server-Side Prototype Pollution Scanner (Burp extension)
- MITRE — CWE-1321

---

## Related
- [[Prototype-Pollution]] — the hub note covering prototype mechanics and the dangerous keys.
- [[Client-Side-Prototype-Pollution]] — the browser variant, where pollution is observable and transient.
- [[Prototype-Pollution-Gadgets]] — gadget classes and how to hunt for them.
- [[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization|Insecure Deserialization]] — the same untrusted-data-becomes-state failure in other ecosystems.
- [[Server-Side-Template-Injection(SSTI)]] — a frequent escalation target for polluted template options.
- [[Cross-Origin-Resource-Sharing-(CORS)]] — context for the `exposedHeaders` detection technique.
- [[Burp-Suite]] — hosts the SSPP scanner extension and Collaborator for OAST confirmation.
