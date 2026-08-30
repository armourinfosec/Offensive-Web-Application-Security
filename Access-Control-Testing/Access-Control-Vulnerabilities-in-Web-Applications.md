# Access Control Vulnerabilities in Web Applications

Access control is the enforcement of *who may do what to which resource*, and it is the only security control in a web application that cannot be delegated to a library, a header or a framework default — every application defines its own resources, its own roles and its own rules, so every application must enforce them itself.

> [!warning] Authorised use only
> Access-control testing works by deliberately requesting resources that belong to other people. On a live system that means reading real users' data, and in some shapes — role changes, deletions, workflow approvals — actually performing privileged actions against real records. Test only with written authorisation, prefer accounts and data you created for the purpose, and agree beforehand what "proved it" looks like so you can stop at a screenshot instead of a deleted user.

---

## Overview

Every request that reaches application logic has already answered two questions and is about to answer a third:

| Question | Control | Failure mode |
| --- | --- | --- |
| *Who are you?* | Authentication | Anyone can claim to be anyone — see [[Authentication-Testing/Readme\|Authentication Testing]] |
| *Are you still who you said?* | Session management | Session theft, fixation, weak tokens — see [[Session-Management/Readme\|Session Management]] |
| *May **you** do **this** to **that**?* | **Access control** | **The subject of this module** |

The third question is the one applications get wrong, because the first two have standard answers and the third never does. A framework can hand you a correct password hash and a correct session cookie; nothing can hand you the knowledge that order `4471` belongs to user `wiener` and that finance staff may refund it but support staff may only view it.

OWASP ranked **Broken Access Control at A01 in the 2021 Top 10** — up from fifth position — after finding that 94% of tested applications exhibited some form of it, and that the category accumulated more occurrences in the dataset than any other. Thirty-four CWEs map into it.

> [!note] Scope of this note
> This is the module primer: the model, the vocabulary, and the failure shapes. Each shape has its own note with a worked exploitation path — the links are in [[Access-Control-Testing/Readme\|the module index]]. Business-logic flaws that *happen* to bypass authorisation are covered by [[Business-Logic-Flaw-Taxonomy]] in the Business Logic module.

---

## How It Works

### The three axes of an access-control decision

A correct decision is a function of three inputs and nothing else:

```text
allow = policy(principal, resource, action)

  principal — the authenticated identity AND its attributes (roles, group,
              tenant, ownership) as the SERVER knows them
  resource  — the specific object, resolved server-side from the request
  action    — what is being done to it, derived from ROUTE IDENTITY
```

Almost every vulnerability in this module is one of these three being taken from the request instead of from the server:

- **`principal` from the request** — a `role=admin` parameter, an `isAdmin` cookie, a JWT claim the server never verifies. See [[User-role-controlled-by-request-parameter]].
- **`resource` from the request without an ownership check** — the classic IDOR. See [[Insecure-Direct-Object-References(IDOR)]].
- **`action` from the request** — authorising on the HTTP verb, the `Referer`, or the front-end path. See [[Method-based-access-control-can-be-circumvented]], [[Referer-based-access-control]], [[URL-based-access-control-can-be-circumvented]].

### Vertical, horizontal, context-dependent

PortSwigger's three-way split is the vocabulary the rest of the module uses:

| Type | Definition | Canonical example |
| --- | --- | --- |
| **Vertical** | A user reaches functionality reserved for a *higher* privilege level | A customer reaching `/admin`, or promoting their own account to administrator |
| **Horizontal** | A user reaches another user's resources at the *same* privilege level | Reading another customer's order, transcript or profile |
| **Context-dependent** | A user performs an action that is valid for them but invalid *at this point in the workflow* | Editing a basket after payment; skipping the approval step in a multi-step flow |

Horizontal escalation frequently *becomes* vertical: read an administrator's account page horizontally, recover their password from it, and the outcome is full vertical escalation. [[User-ID-controlled-by-request-parameter-with-password-disclosure]] is exactly this chain.

### Where enforcement must live

Access control is only real at the point where the resource is actually touched. Everything in front of that point is decoration:

| Layer | What it can do | Why it is not access control |
| --- | --- | --- |
| Hiding the UI element | Reduce accidental clicks | The endpoint is still there; the button was never the control |
| Client-side JavaScript check | Improve UX | Fully attacker-controlled — see *Client-side enforcement* below |
| Reverse proxy / WAF path rule | Defence in depth | Blind to object ownership; bypassable by path or header tricks |
| Obscure or unguessable URL | Nothing | Obscurity is not a control — see [[Unprotected-Admin-Functionality-with-Unpredictable-URL]] |
| **Server-side policy at dispatch, plus a re-check in the service layer** | **Enforce the decision** | **This is the control** |

---

## The failure shapes

### 1. Broken object-level authorisation (IDOR)

The application resolves a resource from a user-supplied identifier and never asks whether the caller owns it.

```http
GET /api/user/profile?id=1001 HTTP/1.1
```

Change `1001` to `1002`; if another user's profile returns, the ownership check is missing. Full treatment in [[Insecure-Direct-Object-References(IDOR)]]. Unguessable identifiers do not fix this — they only mean the attacker must harvest the identifier first, which applications hand out freely in author links, exports and API responses. See [[User-ID-controlled-by-request-parameter-with-unpredictable-user-IDs]].

### 2. Missing function-level authorisation

A privileged *function* has no server-side role check. The route exists, the handler runs, and the only thing that ever stopped a normal user was that the link was not rendered for them.

```text
/admin/dashboard        no role check on the handler
/admin/delete           reachable directly by URL
```

See [[Unprotected-Admin-Functionality]].

### 3. Forced browsing and path discovery

Enumerating or guessing routes that were never linked. The paths come from `robots.txt`, JavaScript bundles, sitemaps, source maps, error messages and wordlists — not from guessing character by character. `robots.txt` in particular is an index of what the developer wanted hidden.

### 4. Parameter tampering

Trusting a request-supplied attribute of the *principal*:

```http
POST /my-account/change-email HTTP/1.1

email=attacker@example.com&roleid=2
```

The `roleid` field was never in the form. Mass assignment binds it anyway. See [[User-role-can-be-modified-in-user-profile]].

### 5. Client-side enforcement

Authorisation implemented in the browser — a disabled button, a hidden route, a JavaScript role check, a response the front end declines to render. All of it is editable by the person it is meant to restrain, and none of it survives `curl`. A particularly common variant leaks data in a response the UI never displays: [[User-ID-Controlled-by-Request-Parameter-with-Data-Leakage-in-Redirect]] returns the victim's API key in the body of a `302` the browser follows without showing.

### 6. Broken workflow ordering

Each step is individually authorised, but the *sequence* is not enforced, so a later step can be replayed directly with a lower-privileged session. See [[Multi-step-process-with-no-access-control-on-one-step]].

---

## Finding It

Access control cannot be scanned for, because a scanner has no idea which resources you are supposed to reach. What it can be is *systematically* tested, and the method is always the same: hold the request constant and vary the identity.

**1. Build the matrix first.** Enumerate roles (anonymous, user, premium, support, admin, tenant-A vs tenant-B) down one axis and privileged operations across the other. The cells are your test cases. Without this you will test whatever you happen to notice.

**2. Get two accounts per privilege level.** Two same-level accounts is the single most valuable thing you can ask for at scoping — horizontal escalation is untestable without them, and it is where most real findings are.

**3. Walk the application as the high-privileged user with the proxy recording.** You now have an authoritative inventory of privileged requests, complete with valid parameters. This is the corpus everything else replays.

**4. Replay each request with a lower-privileged session, changing nothing else.** Swap only the session cookie or bearer token. Anything other than a denial is a finding.

```bash
# Same request, three identities. Only the credential changes.
for tok in "$ADMIN" "$USER" ""; do
  curl -sS -o /dev/null -w "%{http_code} %{size_download}  tok=${tok:0:8}\n" \
    -H "Cookie: session=${tok}" \
    'https://target.example.com/admin-roles?username=wiener&action=upgrade'
done
```

**5. Read the status code sceptically.** A `302` to the login page with the payload already in the body is a pass, not a block. Compare response *sizes*, not just codes — the redirect in step 4 above is why `%{size_download}` is in the command.

**6. Then vary the request instead of the identity.** With a low-privileged session fixed: change the verb, add `X-Original-Url` / `X-Rewrite-Url`, forge `Referer`, add `X-HTTP-Method-Override` or `_method`, alter path case and trailing slashes, and try the API route behind the UI route.

**7. Automate the matrix once you understand it.** [[Autorize-Burp-Suite-extension]] replays every proxied request with a second identity automatically and flags responses that match the privileged one. It is the right tool for coverage, and the wrong tool for context-dependent flaws — it has no model of your workflow.

> [!tip] The finding is the *response*, not the request
> "The server returned 200" is not a finding. "As `wiener`, a low-privileged user, this request returned carlos's email address and password reset token" is. Capture the evidence that shows data crossing a boundary, because that is what makes the report actionable and what stops the fix being a hidden button.

---

## Impact

Broken access control rarely stays contained, because the resource you reach usually contains the credential for the next step.

- **Direct data exposure** at the scale of the identifier space — an IDOR on a sequential ID is a full-table export, not a single record.
- **Vertical escalation to administrator**, which converts a read into full application compromise.
- **Cross-tenant compromise** in multi-tenant SaaS, the single most damaging shape, because one tenant's user reaches another organisation's data entirely within the intended feature set.
- **Integrity and financial loss** where the reachable function writes — refunds, transfers, role grants, deletions.
- **Regulatory exposure**, since the exposed records are usually personal data by definition. See [[Personally-Identifiable-Information-(PII)]].

The requests are individually well-formed and often indistinguishable from legitimate traffic, so exposure tends to persist for a long time before anyone notices.

---

## Detection

The defining property for a defender is that **every request is syntactically valid**. There is no payload, no anomaly in the input, nothing for a signature to match. Detection is therefore about *outcomes and sequences*, never about request contents.

### Instrument the decision, not the request

The prerequisite for everything below is that the access-control decision is logged with the principal, the resource, the action and the verdict. If your logs record only session IDs and status codes, none of the rules that follow will work — add the authenticated principal and its role to the access log first.

```text
ts  principal=wiener  role=user  action=account.read  resource=user:carlos  verdict=DENY
ts  principal=wiener  role=user  action=roles.upgrade resource=user:wiener verdict=ALLOW  ← investigate
```

### The reliable signals

- **Authorisation-denial bursts.** A single session accumulating many `403`s across *different* resource identifiers is enumeration. One denial is a user error; forty against sequential IDs is an attack. Alert on rate and on identifier variety per session.
- **Denials followed by a success on the same resource.** The strongest single indicator in this whole class. `DENY` then `ALLOW` for one `(principal, resource)` pair, seconds apart, means the caller found a bypass — a different verb, a header, an alternate route. Treat as high severity.
- **Access breadth per principal.** Baseline how many distinct objects a normal user touches per hour. Support agents legitimately read many customers; a retail customer reading four hundred orders is not a support agent. This catches successful IDOR, which produces no denials at all.
- **Ownership-invariant checks in the data layer.** Query for access records where the actor is not the owner and holds no role granting it. Like the race-condition case, the evidence of a successful access-control failure lives in the data rather than the traffic.
- **Privileged mutations by non-privileged actors.** Every role grant, deletion and refund should be reconciled against the actor's role *at the time*. This is incident confirmation rather than prevention — it fires after the action — but it is authoritative.

> [!note]
> **What will not detect this.** DAST scanners flag missing headers and injection, not authorisation — they cannot know that order `4471` is not yours. WAFs see a well-formed request to a legitimate endpoint. Rate limiting bounds enumeration speed but not a targeted single-record access. None of these are access-control detection, and treating them as such is how the gap persists.

---

## Remediation

### 1. Deny by default, at one enforcement point

Every route resolves through a single policy check before reaching a handler, and the absence of a policy means deny. Fail closed on unmapped routes, and assert in CI that every route under a privileged prefix has an explicit policy binding — otherwise a new endpoint ships unprotected and nothing fails.

### 2. Authorise on `(principal, resource, action)`

Derive the principal server-side from the session, the resource by loading the object server-side, and the action from the route identity. Never from a parameter, a header, a verb or a `Referer`. The scoped-query pattern makes ownership structural rather than a check somebody can forget:

```sql
-- Not: SELECT * FROM orders WHERE id = :id  (then check owner in application code)
SELECT * FROM orders WHERE id = :id AND tenant_id = :session_tenant AND user_id = :session_user;
```

Zero rows is the denial. There is no branch to omit.

### 3. Re-check in the service layer

The domain method verifies authority itself, redundantly with the middleware. This is what survives a route misconfiguration or a second transport — a queue worker, a gRPC entry point, a CLI task — that never passes through HTTP middleware.

### 4. Make identifiers unguessable, but never rely on it

Random UUIDs raise the cost of enumeration and reduce blast radius. They are a mitigation layered on top of the ownership check, not a replacement for it: an identifier that leaks into a public author link is no longer unguessable.

### 5. Delete client-side "controls" from your security model

Keep them for UX, and assume the attacker sees every route the bundle mentions. Anything the front end declines to render is still in the response.

### 6. Test the matrix in CI

For each privileged route, an automated test replays it as each lower-privileged role and as an anonymous caller, asserting denial. This is the only control that keeps working as the codebase changes, and it is what stops the fix regressing in six months.

> [!warning] Fixing the instance instead of the class
> The instinct after a finding is to add the missing check to the one handler that failed. That leaves a grid of *roles × resources × actions* to human discipline, and the grid grows silently every time an endpoint ships. Centralised, deny-by-default authorisation has no grid to keep in sync.

---

## References

- [OWASP Top 10 2021 — A01 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [OWASP WSTG — 4.5 Authorization Testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/)
- [OWASP Cheat Sheet — Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [PortSwigger Web Security Academy — Access control vulnerabilities](https://portswigger.net/web-security/access-control)
- [CWE-284 — Improper Access Control](https://cwe.mitre.org/data/definitions/284.html)
- [CWE-862 — Missing Authorization](https://cwe.mitre.org/data/definitions/862.html)
- [CWE-863 — Incorrect Authorization](https://cwe.mitre.org/data/definitions/863.html)
- [CWE-639 — Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
- [CWE-425 — Direct Request ('Forced Browsing')](https://cwe.mitre.org/data/definitions/425.html)

---

## Related

- [[Insecure-Direct-Object-References(IDOR)]] — the object-level failure, and the most common finding in this class.
- [[Method-based-access-control-can-be-circumvented]] — authorising on the HTTP verb instead of the route.
- [[URL-based-access-control-can-be-circumvented]] — front-end path filtering defeated by `X-Original-Url`.
- [[Referer-based-access-control]] — gating admin actions on a spoofable header.
- [[Unprotected-Admin-Functionality]] — no server-side check at all, path disclosed by `robots.txt`.
- [[Unprotected-Admin-Functionality-with-Unpredictable-URL]] — why obscurity is not a control.
- [[User-role-controlled-by-request-parameter]] — the principal taken from the request.
- [[User-role-can-be-modified-in-user-profile]] — mass assignment as vertical escalation.
- [[Multi-step-process-with-no-access-control-on-one-step]] — the context-dependent shape.
- [[Autorize-Burp-Suite-extension]] — automating the role matrix across proxied traffic.
- [[Business-Logic-Flaw-Taxonomy]] — where authorisation failures sit relative to other logic flaws.
- [[Source-Code-Review-Methodology]] — finding missing authorisation in source rather than over the network.
- [[Web-Application-Penetration-Test]] — parent topic hub.
