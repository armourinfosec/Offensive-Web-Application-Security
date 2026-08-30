# Access Control Testing

This module covers how web applications get authorization wrong — IDOR, parameter-controlled identity and roles, URL/method/`Referer` bypasses, unprotected admin functionality, and multi-step workflows that only check permissions on some steps.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

## Overview

Access control is the layer that decides *what an authenticated user is allowed to do*. Authentication proves who you are; authorization decides what that identity may reach. Almost every serious finding in this module comes from the same root cause: the application derives an access decision from something the client controls — an `id` parameter, a `roleid` field, a cookie value, an HTTP method, a `Referer` header, or a proxy header such as `X-Original-Url` — instead of from trusted server-side session state. Broken Access Control sits at **A01** in the OWASP Top 10 (2021) precisely because it is this easy to get wrong and this damaging to get wrong.

The notes here split into four practical clusters. **IDOR and parameter-controlled identity** covers the horizontal case: [[Insecure-Direct-Object-References(IDOR)]] as the concept note, then four PortSwigger lab write-ups where a `/my-account?id=` parameter hands you another user's data, their password, their API key via a redirect body, or their record behind an "unpredictable" GUID. **Role manipulation** covers the vertical case: promoting yourself to administrator by flipping a cookie or by smuggling a `roleid` field into a profile-update request (mass assignment). **Control-mechanism bypass** covers applications that do have a check, but attach it to the wrong thing — the URL path, the HTTP verb, or a spoofable header. **Admin functionality and multi-step flows** covers reaching privileged endpoints that were never protected at all, and replaying the one step of a workflow that forgot to re-authorize.

Read [[Access-Control-Vulnerabilities-in-Web-Applications]] first — it frames the whole module, distinguishes broken access control (the vulnerability class) from privilege escalation (the outcome), and defines horizontal versus vertical escalation. Then work the labs. [[Autorize-Burp-Suite-extension]] is the tooling note: it explains how to replay every proxied request with a low-privilege session and diff the responses, which is how you find these flaws at scale rather than one endpoint at a time.

The lab write-ups are detailed and reproducible, but they are lab write-ups — they carry live PortSwigger Academy hostnames and session cookies from the author's own instances, which are long expired and exist only to show request shape. You should already be comfortable with Burp Proxy and Repeater, and with running two browser sessions (normal and private) side by side to hold two identities at once. Note that [[Business-Logic-Vulnerabilities]] currently lives in this folder for historical reasons; it is a general logic-flaw reference and conceptually belongs to the **Business Logic and Race Conditions** module — it is kept here because access-control failures and logic failures overlap heavily in the multi-step workflow labs.

## Learning Objectives

By the end of this module you will be able to:

- Distinguish broken access control from privilege escalation, and horizontal from vertical escalation, and classify a finding correctly in a report.
- Identify and exploit IDOR by manipulating client-supplied object references, including cases where identifiers are GUIDs that leak elsewhere in the application.
- Recover sensitive data from responses that the application intended to suppress, such as an API key present in the body of a `302` redirect.
- Escalate to administrator by tampering with role-bearing cookies and by mass-assigning a role field into a profile-update request.
- Bypass access controls that are anchored to the wrong request component — URL path (`X-Original-Url`), HTTP method, or the `Referer` header.
- Discover unprotected admin functionality through `robots.txt`, HTML source, and JavaScript, and explain why an unguessable URL is not a control.
- Break a multi-step privileged workflow by replaying only the step that lacks an authorization check.
- Run a systematic authorization sweep with Autorize, interpret its Bypassed / Enforced / Is-enforced verdicts, and manually validate every hit before reporting it.

## Topics Covered

This module contains **16 notes**.

| Note | Topic |
| --- | --- |
| [[Access-Control-Vulnerabilities-in-Web-Applications]] | Module primer — broken access control vs privilege escalation, horizontal/vertical escalation, missing function-level access control, forced browsing, parameter tampering, client-side-only checks |
| [[Insecure-Direct-Object-References(IDOR)]] | IDOR concept note plus the `download-transcript` lab, where a predictable transcript filename discloses another user's chat and password |
| [[User-ID-controlled-by-request-parameter]] | Canonical IDOR lab — changing `/my-account?id=wiener` to `id=carlos` returns another user's account page |
| [[User-ID-controlled-by-request-parameter-with-password-disclosure]] | IDOR variant where the victim's account page renders their password in clear text, enabling full account takeover |
| [[User-ID-Controlled-by-Request-Parameter-with-Data-Leakage-in-Redirect]] | IDOR variant where the authorization check runs too late — the `302` redirect response body still contains the victim's API key |
| [[User-ID-controlled-by-request-parameter-with-unpredictable-user-IDs]] | IDOR against GUID identifiers — the target's GUID is harvested from blog author links, defeating "unguessable IDs" as a control |
| [[User-role-controlled-by-request-parameter]] | Vertical escalation by flipping a client-side role value (`Admin=false` → `Admin=true`) to reach `/admin` |
| [[User-role-can-be-modified-in-user-profile]] | Mass assignment — adding `roleid=2` to the change-email request promotes the account to administrator |
| [[URL-based-access-control-can-be-circumvented]] | Front-end path filtering bypassed by supplying the real target in the `X-Original-Url` header while the visible path stays `/` |
| [[Method-based-access-control-can-be-circumvented]] | Authorization enforced only for one HTTP verb — switching `POST` to `GET` on an admin-roles endpoint slips past the check |
| [[Referer-based-access-control]] | Admin routes gated on a spoofable `Referer` header; forging it grants a normal user admin actions |
| [[Unprotected-Admin-Functionality]] | Admin panel with no server-side check at all, its path disclosed by a `Disallow` entry in `robots.txt` |
| [[Unprotected-Admin-Functionality-with-Unpredictable-URL]] | Same flaw hidden behind an obscure path — recovered from HTML source or JavaScript, proving obscurity is not access control |
| [[Multi-step-process-with-no-access-control-on-one-step]] | Role-change workflow where only step one is authorized; replaying the confirmation request with a normal session self-promotes to admin |
| [[Autorize-Burp-Suite-extension]] | Automating authorization testing — session setup, scope and noise control, response comparison, result verdicts, and the tool's limitations |
| [[Business-Logic-Vulnerabilities]] | Signpost note — business-logic flaws are a category in their own right and are taught in the Business Logic and Race Conditions module; this orients you and hands off to [[Business-Logic-Flaw-Taxonomy]] |

## Practical Labs

> [!note] Hands-on labs
> Every lab note in this module maps to a free **PortSwigger Web Security Academy** access-control lab; each note carries its lab URL, so work them in the Academy directly with Burp Suite Community or Professional. Suggested order: the two unprotected-admin labs first (they need almost no tooling), then the four `id`-parameter IDOR labs, then the two role-manipulation labs, then the three bypass labs (`URL`, method, `Referer`), and finish with the multi-step workflow lab. Once you have solved them by hand, replay the same targets with [[Autorize-Burp-Suite-extension]] configured with a low-privilege session, and confirm the tool flags what you already know is broken — that calibration is what makes its output trustworthy on a real engagement. Two guided labs in the course-wide collection give you offline targets: [[Lab-Juice-Shop-Broken-Access-Control]] (horizontal and vertical bypass against OWASP Juice Shop) and [[Lab-Mass-Assignment-Privilege-Escalation]] (a self-hosted Flask API where an unbound `is_admin` field is the whole flaw). The capstone that builds the full principals × operations × objects grid is [[Mini-Projects/Access-Control-Matrix-Project|Access Control Matrix Project]].

## Best Practices

- Map the application's roles first. Enumerate every privilege level (unauthenticated, low-privilege, admin) and register or obtain an account for each *before* you start testing — you cannot prove an authorization flaw with one identity.
- Test every endpoint from every identity, not just the UI paths one identity can see. Crawl as admin, then replay as a low-privilege user and as no user at all.
- Change one variable per request. Swap the session cookie but keep the parameters, then swap the parameters but keep the session — otherwise you cannot say which control failed.
- Read the whole response, not the status code. A `302` or `401` can still ship the protected data in its body, as the redirect-leakage lab shows.
- Treat "unguessable" identifiers as discoverable. Search blog author links, JSON APIs, export functions, and error messages for GUIDs before concluding an ID is safe.
- Retry blocked requests with a different HTTP method, a forged `Referer`, and proxy headers such as `X-Original-Url` — the check often lives on only one of them.
- Look for hidden and undocumented functionality in `robots.txt`, sitemaps, HTML comments, and bundled JavaScript; front-end code frequently references admin routes the back end never protects.
- When a sensitive action spans several requests, replay each step in isolation from a low-privilege session — the last step is the one that is usually unprotected.
- Try adding fields the form does not send (`role`, `roleid`, `isAdmin`, `userId`) to profile and settings updates; mass assignment is a quiet, high-impact finding.
- Manually validate every automated hit. Autorize is a lead generator, not evidence.
- Record the exact request, the identity used, and the resulting evidence for each finding — access-control reports are only credible when the reader can reproduce the privilege boundary you crossed.

## Security Considerations

> [!warning] Test only what you are authorized to test
> Access-control testing means deliberately reading and altering data belonging to other accounts. On a real engagement that is only lawful inside a signed scope, and it should be done against test accounts you created, never real customers. Exfiltrating another person's credentials, API keys, or personal data — even to prove the finding — can breach data-protection law and your own engagement terms. Prove the boundary crossed, capture the minimum evidence needed, and stop. Destructive proof-of-concept actions such as the labs' "delete carlos" step have no place in production.

- Fix these flaws server-side and centrally. Per-route ad hoc checks are how one step in a workflow ends up unguarded.
- Derive identity from the session, never from a request parameter, cookie value, or header.
- Deny by default: an endpoint with no explicit authorization rule should be unreachable, not open.
- Enforce ownership checks per object, not just per route — role is not the same as "owns this record".
- Run the authorization check *before* retrieving or rendering protected data, so a late redirect cannot leak a response body.
- Allowlist which fields a user may update, blocking role and privilege fields from mass assignment.
- Strip client-supplied proxy headers (`X-Original-Url`, `X-Rewrite-Url`, `X-Forwarded-*`) at the edge and let only trusted reverse proxies set them.
- Never store or return credentials in clear text; hash with bcrypt or Argon2 and keep passwords out of every response.
- Log and alert on denied authorization attempts — repeated `403`s against object identifiers are a strong IDOR-hunting signal.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Changing the `id` parameter just redirects you to `/login` | The check runs late and the browser follows the redirect. Repeat the request in Burp Repeater and read the raw `302` body — the protected data is often still there. |
| The identifier is a GUID, so there is nothing to increment | Do not guess it, harvest it. Check blog post author links, profile pages, JSON API responses, and search results for other users' GUIDs, then substitute one. |
| The forged `Referer` gets you into `/admin` but the delete action still fails | The follow-up action is a separate request with its own check. Add the same `Referer` header to the delete request, not only the panel request. |
| Switching `POST` to `GET` returns a `405` or an empty page | The parameters did not move with the verb. Body parameters must become query-string parameters when you convert the request — Burp's "Change request method" handles this. |
| Autorize reports everything as bypassed | The low-privilege session you configured is invalid or expired, so both requests are effectively the same identity. Re-capture a fresh session and confirm it authenticates on its own first. |
| Autorize floods with noise from static assets | Scope was never restricted. Set Burp Target scope, enable the scope filter, and exclude `.js`, `.css`, and image requests, plus logout endpoints that would kill your session. |
| The confirmation step of a multi-step flow returns you to step one | You are missing state the server expects — a CSRF token or a workflow identifier from the earlier request. Capture the genuine admin flow first, then swap only the session cookie and the target username. |
| You promoted your role but `/admin` still shows "access denied" | The role was cached in your existing session. Log out and back in, or refresh the session, so the new role is loaded. |
| A cookie flip has no effect | The value is signed or server-side; the cookie is a mirror of state, not the state itself. Look for the role in a request body or a JWT claim instead. |

## References

- [OWASP Top 10 (2021) — A01: Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [OWASP Web Security Testing Guide — Authorization Testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/)
- [OWASP WSTG — Testing for Insecure Direct Object References](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [OWASP Mass Assignment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html)
- [PortSwigger Web Security Academy — Access control vulnerabilities](https://portswigger.net/web-security/access-control)
- [PortSwigger Web Security Academy — Access control labs](https://portswigger.net/web-security/all-labs#access-control-vulnerabilities)
- [CWE-284: Improper Access Control](https://cwe.mitre.org/data/definitions/284.html)
- [CWE-639: Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
- [CWE-862: Missing Authorization](https://cwe.mitre.org/data/definitions/862.html)
- [Autorize on the BApp Store](https://portswigger.net/bappstore/f9bbac8c4acf4aefa4d7dc92a991af2f)
- [Autorize source on GitHub](https://github.com/PortSwigger/autorize)

## Related Notes

- [[Access-Control-Vulnerabilities-in-Web-Applications]] — the concept note that frames every lab in this folder; read it first.
- [[Insecure-Direct-Object-References(IDOR)]] — the single most common finding in this module and the anchor for the four `id`-parameter labs.
- [[Autorize-Burp-Suite-extension]] — turns the manual two-session method into a repeatable sweep across an entire application.
- [[Business-Logic-Vulnerabilities]] — the logic-flaw counterpart to these authorization flaws; belongs conceptually to the Business Logic and Race Conditions module.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content

## Navigation

- **Previous:** [[Session-Management/Readme|6. Session Management]]
- **Home:** [[Readme|Course Home]]
- **Next:** [[Injection/Readme|8. Injection]]
