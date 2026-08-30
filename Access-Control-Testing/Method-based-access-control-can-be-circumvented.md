# Method-based access control can be circumvented

An application that decides *whether* you may do something by looking at *how* you asked has no access control at all — the HTTP method is attacker-controlled, so authorising on it means authorising on a value the attacker sets.

> [!warning] Authorised use only
> The endpoints this technique reaches are privileged by definition: role grants, user deletion, account promotion. A successful test does not report a possibility — it performs the action. Use accounts you created, prefer a target you can restore, and agree in advance whether "promote my own test account" is acceptable evidence before you send the request.

---

## Overview

Method-based access control is the pattern where authorisation is attached to a `(path, verb)` pair rather than to the route's identity. The check exists — it is simply bound to one verb, and the framework happily dispatches the others to the same handler.

```text
POST /admin-roles   → authorisation check runs   → 403 for a normal user
GET  /admin-roles   → no check registered        → handler runs anyway
```

This sits in the **vertical escalation** family described in [[Access-Control-Vulnerabilities-in-Web-Applications]], alongside its siblings [[URL-based-access-control-can-be-circumvented]] (the path is the trusted input) and [[Referer-based-access-control]] (a header is the trusted input). All three are the same mistake wearing different clothes: an access-control decision derived from something in the request.

It maps to [CWE-650](https://cwe.mitre.org/data/definitions/650.html) — *Trusting HTTP Permission Methods on the Server Side* — and is tested under [WSTG-ATHZ-02](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/02-Testing_for_Bypassing_Authorization_Schema), bypassing the authorisation schema.

---

## How It Works

### Why the other verb reaches the handler

Three mechanisms produce this bug, and they fail in different places:

| Mechanism | Where the check lives | Why it is bypassable |
| --- | --- | --- |
| **Web-server directive** — Apache `<Limit POST>`, an nginx `location` block matching on `$request_method` | In front of the application | Constrains only the verbs named. `<Limit>` in particular restricts *only* the listed methods and silently permits the rest — a long-standing footgun. |
| **Per-verb handler check** — the check is written inside the `POST` branch | In application code | The `GET` branch is a different function. Nobody wrote the check there. |
| **Permissive routing** — a catch-all or `match any` route | In the router | The route resolves for every verb; only the body of the handler differs. |

A fourth path exists even when the front end genuinely blocks odd verbs: **method override**. Many frameworks honour `X-HTTP-Method-Override`, `X-Method-Override`, `X-HTTP-Method` or a `_method` parameter, resolving the *effective* method after the proxy has already made its decision. The proxy sees the verb it allows; the application acts on the verb the attacker wanted.

### Framework behaviour worth knowing

- `HEAD` is mapped onto the `GET` handler by most stacks, so a `GET`-blocking rule that forgets `HEAD` still executes the handler — the response body is discarded, but the *side effect* has happened.
- `GET` handlers that mutate state are the precondition for this whole class. A `GET` that upgrades a role is a design fault before it is an access-control fault, and it also makes the action reachable by CSRF and by prefetching.

---

## Finding It

**1. Inventory the privileged routes as the high-privileged user.** Browse the admin surface with the proxy recording. Every state-changing admin request is a candidate.

**2. Replay each one with a low-privileged session, verb unchanged.** Establish the baseline denial. If it does not deny here, you have a plain missing-authorisation finding rather than this one.

**3. Sweep the verb, holding everything else constant.** Move body parameters into the query string when switching to `GET`.

```bash
# Same route, same low-privileged session, one verb at a time.
for m in GET HEAD PUT PATCH DELETE OPTIONS TRACE; do
  printf '%-8s ' "$m"
  curl -sS -o /dev/null -w '%{http_code} %{size_download}\n' \
    -X "$m" -H "Cookie: session=$LOW_PRIV_SESSION" \
    'https://target.example.com/admin-roles?username=wiener&action=upgrade'
done
```

**4. Try the override headers if the verbs are filtered at the edge.**

```bash
curl -sS -o /dev/null -w '%{http_code}\n' \
  -X POST -H "Cookie: session=$LOW_PRIV_SESSION" \
  -H 'X-HTTP-Method-Override: GET' \
  'https://target.example.com/admin-roles?username=wiener&action=upgrade'
```

**5. Read the outcome, not the status code.** A `200` proves dispatch; it does not prove the action occurred. Verify the side effect independently — re-read the account, check the role. Equally, a `302` may mean the action succeeded and then redirected.

> [!tip] Burp workflow
> Repeater's **Change request method** context-menu action converts between `GET` and `POST` and moves the parameters for you, which is the whole test for the common case. For the wider sweep, Intruder positioned on the method token with a verb list is faster than editing by hand.

---

## Exploitation

### Lab walkthrough — PortSwigger `method-based-access-control`

The application restricts the admin role-upgrade function to `POST`. The authorisation check is bound to that verb; the route still resolves for `GET`.

1. Log in as the administrator and use the admin panel to upgrade a user, capturing the request. It is a `POST` to `/admin-roles`.
2. Log in as the low-privileged user `wiener` in a separate session.
3. Send the captured admin request to Repeater, replace the session cookie with `wiener`'s, and send it. The `POST` is correctly denied.
4. Change the method to `GET`, moving the parameters into the query string:

   ```http
   GET /admin-roles?username=wiener&action=upgrade HTTP/2
   Host: target-lab.web-security-academy.net
   Cookie: session=REDACTED
   Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8
   Referer: https://target-lab.web-security-academy.net/admin
   ```

5. The request succeeds. `wiener` is now an administrator — the check that guarded `POST` was never registered for `GET`.

Lab: <https://portswigger.net/web-security/access-control/lab-method-based-access-control-can-be-circumvented>

---

## Impact

- **Vertical privilege escalation to administrator**, which is full application compromise in most designs.
- **Execution of any admin-only action** the route exposes — role grants, deletions, configuration changes.
- **Complete bypass of the intended authorisation model**, since the control that existed was never a control.
- **Persistence**, because the attacker's own account now legitimately holds the elevated role and no longer needs the bypass.

---

## Detection

This bypass is one of the more visible access-control failures, because the anomaly lives in a field every web server already logs: the **request method**. What is usually missing is not the telemetry but the *correlation* — method against route, and status against the caller's role.

- **Method against route, from access logs.** Every access-log format records the verb and path. Alert on any method a privileged route is not documented to accept — a `GET` or `HEAD` on a POST-only `/admin-roles`, `/admin/delete`, `/api/*/promote`. This is a static comparison against your own route table, so it needs no learning period.

- **Method-override headers and parameters.** `X-HTTP-Method-Override`, `X-Method-Override`, `X-HTTP-Method`, and the `_method` form/query parameter are the second half of this attack when the front end genuinely blocks odd verbs. They are not logged by default in most access-log formats — add them explicitly. In a first-party browser application they should appear only where the framework emits them, so their presence anywhere near an admin path is high signal.

- **Status against role — the sequence, not the single request.** The strongest indicator is a *pair*: the same session hitting the same path, denied on one method and permitted on another, seconds apart.

```text
10.0.0.7 "POST /admin-roles" 403 session=8CapMcXf role=user
10.0.0.7 "GET  /admin-roles?username=wiener&action=upgrade" 200 session=8CapMcXf role=user
```

  A `403 → 200` on one path with only the verb changed is close to unambiguous. Detecting it requires the access log to carry the authenticated principal and its role, not just the session id — if it does not, add that field first, because everything else here degrades without it.

- **Verb sweeps.** A single session issuing `HEAD`, `PUT`, `PATCH`, `DELETE`, `TRACE` against one URL within a few seconds is a method-fuzzing tool, not a browser. Rate-and-variety per (session, path) is a cheap, low-noise rule.

- **The application audit log is the authoritative signal — and it is late.** A role-upgrade or user-deletion record whose actor is not a member of the admin group proves the bypass succeeded. It fires *after* the privileged action has already executed, so treat it as incident confirmation rather than prevention. Log the actor, the target, the action and the originating request method on every privileged mutation so this correlation is possible at all.

> [!note]
> **What normal traffic looks like.** `HEAD` from uptime monitors, link-checkers and CDN health probes is constant and benign. `OPTIONS` is routine CORS preflight. Several frameworks (Laravel, Rails, Symfony) legitimately emit `_method=PUT` / `_method=DELETE` from ordinary HTML forms, so a blanket alert on override parameters will page on your own application. Baseline which routes and which user agents produce these before enabling the rule, and scope the alert to *privileged* paths rather than the whole site.

---

## Remediation

The controls below are ordered by how much of the flaw they remove. The first two are structural — they make the bypass impossible rather than blocking the specific verb an attacker tried.

### 1. Make routing deny-by-default on method

The router should accept only the exact verbs registered for a route and return `405` for everything else *before* the handler is reached. The failure in this lab is not that `GET` was allowed — it is that an unregistered method still fell through to business logic. A route table where `POST /admin-roles` exists and `GET /admin-roles` simply does not resolve to a handler ends the attack at dispatch.

```text
POST   /admin-roles  -> AdminRoleController::upgrade   [policy: role.admin]
GET    /admin-roles  -> 405 Method Not Allowed
*      /admin/*      -> 403 unless policy matched
```

### 2. Authorise on `(principal, resource, action)` — never on the verb

Derive `action` from the *route identity*, not from `$_SERVER['REQUEST_METHOD']`. One enforcement point — a middleware, filter or interceptor that runs before dispatch for every route — evaluates the policy. Because it never reads the method, changing the method cannot change the decision. Centralising this also means a new endpoint inherits enforcement automatically instead of needing a developer to remember it.

### 3. Reject method-override at the edge

If your framework does not use `X-HTTP-Method-Override` / `_method`, strip both at the reverse proxy or WAF. If it does, ensure the override is resolved *before* the authorisation middleware runs, so the policy sees the effective method — an override applied after the check is exactly the same bug in a new place.

### 4. Fail closed on unmapped routes

A privileged path with no policy entry must deny, not permit. Enforce this in CI: enumerate the route table, assert every route under an admin prefix has an explicit policy binding, and fail the build otherwise.

### 5. Re-assert permission in the service layer

The domain method that performs the upgrade or deletion checks the caller's authority itself. This is redundant with (2) by design — it is what survives a route misconfiguration, an internal caller, or a second transport (queue worker, gRPC, CLI) that never passes through the HTTP middleware.

### 6. Test every verb, not just the intended one

For each privileged route, an automated test replays it as a low-privileged user with `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD` and with each override header, asserting `403` or `405` in all cases. This is the only control that keeps working as the codebase changes.

> [!warning]
> **Why per-verb allow-lists keep failing.** The instinct after finding this bug is to add the missing check to the `GET` branch. That fixes one cell in a grid of *methods × routes* and leaves every other cell to human discipline. The grid grows every time someone adds an endpoint, and it grows silently — nothing fails when a new route ships without its `PUT` case covered. Worse, the enforcement often lives in a different layer than the routing (a proxy rule, a `<Limit GET POST>` block, an API-gateway policy), so a framework that quietly maps `HEAD` onto the `GET` handler, or honours `_method`, defeats the rule without anyone editing it. Verb-agnostic authorization at a single point has no grid to keep in sync: there is one decision, and it does not have a method-shaped hole in it.

---

## Key takeaway

**HTTP methods are not security boundaries.** Every sensitive endpoint must verify the caller's authority regardless of the verb used to reach it — and the check belongs at dispatch, not inside one handler branch.

---

## References

- [PortSwigger Web Security Academy — Method-based access control can be circumvented](https://portswigger.net/web-security/access-control/lab-method-based-access-control-can-be-circumvented)
- [OWASP WSTG — 4.5.2 Testing for Bypassing Authorization Schema (WSTG-ATHZ-02)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/02-Testing_for_Bypassing_Authorization_Schema)
- [CWE-650 — Trusting HTTP Permission Methods on the Server Side](https://cwe.mitre.org/data/definitions/650.html)
- [CWE-863 — Incorrect Authorization](https://cwe.mitre.org/data/definitions/863.html)
- [Apache HTTP Server — `<Limit>` directive and why it restricts only the named methods](https://httpd.apache.org/docs/current/mod/core.html#limit)
- [RFC 9110 §9 — HTTP Semantics: methods, safety and idempotency](https://www.rfc-editor.org/rfc/rfc9110.html#name-methods)

---

## Related

- [[Access-Control-Vulnerabilities-in-Web-Applications]] — the parent model and where verb-based checks sit in it.
- [[URL-based-access-control-can-be-circumvented]] — the sibling bypass, trusting the front-end path.
- [[Referer-based-access-control]] — the sibling bypass, trusting a spoofable header.
- [[Unprotected-Admin-Functionality]] — the same outcome with no check present at all.
- [[Multi-step-process-with-no-access-control-on-one-step]] — authorisation applied to some steps but not the sequence.
- [[Autorize-Burp-Suite-extension]] — replaying privileged requests as a second identity at scale.
- [[Source-Code-Review-Methodology]] — finding per-verb checks and permissive routes in source.
- [[Web-Application-Penetration-Test]] — parent topic hub.
