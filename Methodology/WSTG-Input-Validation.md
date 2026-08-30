# WSTG Input Validation

Input Validation is the WSTG category testing what happens when attacker-controlled data reaches an interpreter, a browser, another origin, or an application's own object model — the widest category in the guide, spanning injection, cross-site scripting, request framing abuse, SSRF, and mass assignment. It runs after Configuration, Identity, Authentication, and Session groundwork, since most of these twenty cases need an authenticated session and mapped entry points before a probe means anything.

## Scope of this category

INPV covers the point where untrusted input crosses a trust boundary into an interpreter (SQL, LDAP, XPath, a shell, a template engine), a browser (XSS), another origin (SSRF, Host Header Injection), or an application's object graph (mass assignment). It excludes the platform-layer misconfiguration Configuration and Deployment Management already tests. Seven cases carry a named boundary mismatch worth flagging before the table: WSTG-INPV-05 (SQL Injection) and WSTG-INPV-11 (Code Injection) both stay in `Injection/`, their own centre of gravity — only their sub-variants move out, LFI/RFI (-11.1/-11.2) to `File-Handling/`, while SQLi's per-DBMS sub-tests (-05.1 through -05.8) are simply not broken out as separate rows. WSTG-INPV-15 (HTTP Splitting/Smuggling) belongs to `HTTP-Desync-and-Caching/`, WSTG-INPV-18 (SSTI) to `Serialization-and-Templating/`, and WSTG-INPV-19 (SSRF) to `Server-Side-Attacks/`. WSTG-INPV-16 (HTTP Incoming Requests) routes to `Recon-and-Mapping/` rather than `Injection/`: it is passive, server-side monitoring of background HTTP traffic — no payload is ever sent — so it is an observation technique that feeds the rest of the assessment, not an attack against an input field, and belongs with the other reconnaissance work rather than the injection sweep. WSTG-INPV-03 (HTTP Verb Tampering) is a different kind of mismatch again: in WSTG v4.2 the case itself is a retired stub whose content was merged into WSTG-CONF-06 (Test HTTP Methods), a Configuration and Deployment Management case — so this router carries a row for an ID whose real content now lives in a different category entirely; see the row below and the Coverage gaps section for how that is handled. Several other rows also land outside `Injection/` for unrelated reasons — Client-Side-Attacks, Access-Control-Testing, Tooling, Server-Side-Attacks, Practical-Labs — reflecting how widely INPV's twenty cases range, not a further mismatch. This note routes to each; it does not re-teach payload construction that already has a home.

> [!warning] `WSTG-INPV-03` is a retired stub in v4.2
> The current WSTG v4.2 text for `WSTG-INPV-03` (Testing for HTTP Verb Tampering) is a one-line merge stub: "This content has been merged into: Test HTTP Methods" — WSTG-CONF-06, a Configuration and Deployment Management case. The ID is retained here for citation stability; the row below still routes to this vault's own verb-tampering material, but the case's actual WSTG-defined content now lives in a different category than this router covers.

## Testing order

Test the two structural cases first — HTTP Verb Tampering and HTTP Parameter Pollution (WSTG-INPV-03, -04) — since they change how the request itself is built and parsed, reshaping every probe that follows. Run the client-side and injection sweep next — Reflected and Stored XSS (-01, -02), SQL Injection with its per-DBMS sub-variants (-05), LDAP (-06), XML (-07), SSI (-08), XPath (-09), IMAP/SMTP (-10), Code Injection with its LFI/RFI sub-variants (-11), Command Injection (-12), Format String (-13) — since all fuzz the same entry points, batch them against every parameter. Test Incubated Vulnerability (-14) once those injection points are mapped, since it depends on a payload already planted and waiting to fire elsewhere. Group HTTP Splitting/Smuggling and Host Header Injection (-15, -17), since both manipulate how a request is framed rather than a parameter's value. Run HTTP Incoming Requests (-16) for the duration of the engagement rather than waiting its turn: it is not a manipulation probe but passive server-side monitoring of inbound and outbound traffic — a reverse proxy, port forwarding, or a packet capture — so it can start immediately. Leave SSTI and SSRF (-18, -19) for later, since both need application-specific context — a template engine identified, an outbound-request sink found — before they can be weaponised. Test Mass Assignment (-20) last: it needs the object model every prior case has, by then, helped map.

## Test cases

| ID | Test | Where it's covered |
|----|------|--------------------|
| WSTG-INPV-01 | Testing for Reflected Cross Site Scripting | [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Cross-Site-Scripting(XSS)\|Cross-Site Scripting (XSS)]] |
| WSTG-INPV-02 | Testing for Stored Cross Site Scripting | [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Stored-Cross-Site-Scripting\|Stored Cross-Site Scripting]] |
| WSTG-INPV-03 | Testing for HTTP Verb Tampering | [[Access-Control-Testing/Method-based-access-control-can-be-circumvented\|Method-based access control can be circumvented]] — retired ID, content merged into WSTG-CONF-06 in v4.2; retained here for citation stability, see callout above |
| WSTG-INPV-04 | Testing for HTTP Parameter Pollution | [[Injection/HTTP-Parameter-Pollution\|HTTP Parameter Pollution]] |
| WSTG-INPV-05 | Testing for SQL Injection | [[Injection/SQL-Injection/SQL-Injection(SQLi)\|SQL Injection (SQLi)]] |
| WSTG-INPV-06 | Testing for LDAP Injection | [[Injection/LDAP-Injection-in-Web-Applications\|LDAP Injection in Web Applications]] |
| WSTG-INPV-07 | Testing for XML Injection | [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/XML-eXternal-entity(XXE)-Injection\|XML eXternal entity (XXE) Injection]] |
| WSTG-INPV-08 | Testing for SSI Injection | [[Injection/Server-Side-Includes-Injection\|Server-Side Includes Injection]] |
| WSTG-INPV-09 | Testing for XPath Injection | [[Injection/XPath-Injection\|XPath Injection]] |
| WSTG-INPV-10 | Testing for IMAP SMTP Injection | [[Injection/IMAP-SMTP-Injection\|IMAP SMTP Injection]] |
| WSTG-INPV-11 | Testing for Code Injection | [[Injection/Code-Injection/Code-Injection\|Code Injection]] |
| WSTG-INPV-12 | Testing for Command Injection | [[Injection/OS-Command-Injection/Blind-Command-Injection-Payloads\|Blind Command Injection Payloads]] |
| WSTG-INPV-13 | Testing for Format String Injection | [[Injection/Format-String-Injection\|Format String Injection]] |
| WSTG-INPV-14 | Testing for Incubated Vulnerability | [[Injection/Incubated-Vulnerability-Testing\|Incubated Vulnerability Testing]] |
| WSTG-INPV-15 | Testing for HTTP Splitting Smuggling | [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/Exploiting-Request-Smuggling\|Exploiting Request Smuggling]] |
| WSTG-INPV-16 | Testing for HTTP Incoming Requests | [[Recon-and-Mapping/HTTP-Incoming-Request-Monitoring\|HTTP Incoming Request Monitoring]] |
| WSTG-INPV-17 | Testing for Host Header Injection | [[Server-Side-Attacks/HTTP-Host-Header-Attacks/HTTP-Host-Header-Attacks\|HTTP Host Header Attacks]] |
| WSTG-INPV-18 | Testing for Server-side Template Injection | [[Serialization-and-Templating/Server-Side-Template-Injection(SSTI)/Server-Side-Template-Injection(SSTI)\|Server-Side Template Injection (SSTI)]] |
| WSTG-INPV-19 | Testing for Server-Side Request Forgery | [[Server-Side-Attacks/Server-Side-Request-Forgery/Server-Side-Request-Forgery\|Server-Side Request Forgery]] |
| WSTG-INPV-20⁵ | Testing for Mass Assignment | [[Practical-Labs/Lab-Mass-Assignment-Privilege-Escalation\|Lab: Mass Assignment Privilege Escalation]] |

WSTG-INPV-05 subsumes eight v4.2 per-DBMS sub-tests — 05.1 Oracle, 05.2 MySQL, 05.3 SQL Server, 05.4 PostgreSQL, 05.5 MS Access, 05.6 NoSQL, 05.7 ORM, 05.8 client-side — numbered by WSTG as sub-checks under one parent, not independent IDs, so they are not broken out as separate rows here; `Injection/` (65 notes) covers most of these DBMS-specific paths individually. WSTG-INPV-11's two sub-variants, Local File Inclusion (11.1) and Remote File Inclusion (11.2), route to `File-Handling/` rather than the generic code-evaluation note above, since file inclusion is a distinct path-handling surface, not a construct-evaluation sink.

## Beyond WSTG

**Caching.** Cache **poisoning** has no test case in either WSTG v4.2 or v5.0-dev. Cache **deception** does reach the standard, but under another name and in another category: the v5.0-dev *Test for Path Confusion* case is routed to [[HTTP-Desync-and-Caching/Web-Cache-Deception|Web Cache Deception]] by [[WSTG-Configuration-and-Deployment-Management]], because path confusion is the mechanism deception exploits — see that router for the exact ID and row. This vault's `HTTP-Desync-and-Caching/` module (16 notes) teaches both as first-class techniques — [[HTTP-Desync-and-Caching/Web-Cache-Poisoning|Web Cache Poisoning]] and [[HTTP-Desync-and-Caching/Web-Cache-Deception|Web Cache Deception]]. The three are distinct mechanisms, not variants of one: poisoning is a cache-**key**-vs-origin-**behaviour** discrepancy, deception a cache-**storage-rule**-vs-origin-**path-parsing** discrepancy, and WSTG-INPV-15's smuggling a front-end/back-end **message-length** disagreement. No WSTG ID is invented for cache poisoning; it is named here as coverage beyond the standard, outside the table above.

**Insecure deserialization.** Neither WSTG release has a deserialization test case, so no row above routes to one — yet it belongs in this phase, wherever a request carries a serialized object, and this router already routes the SSTI and XXE halves of the same `Serialization-and-Templating/` module. The remaining half is [[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization|Insecure Deserialization]] for the primitive, [[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization-Chains|Insecure Deserialization Chains]] and [[Serialization-and-Templating/Insecure-Deserialization/ysoserial|ysoserial]] for turning it into execution, and [[Serialization-and-Templating/Insecure-Deserialization/JNDI-Injection-and-Log4Shell|JNDI Injection and Log4Shell]] for the lookup-driven variant. No WSTG ID is invented for it: the gap is the standard's, not the application's.

## What "done" looks like

A verdict — pass, fail, or not-applicable — recorded against all twenty cases, with SQL Injection tested against whichever per-DBMS sub-variant is actually in play, not assumed proven by a generic payload that happened to work. Every finding traced to a concrete sink: the interpreter, the browser context, or the outbound request the tainted data reached. For Mass Assignment, a diff between the fields the API documents or its client expects and what the object binder actually accepts. For SSRF and Host Header Injection, confirmation of what internal or otherwise-unreachable resource the forged request actually reached, not merely that it was sent without error. Every case routed to another module is cross-referenced there rather than re-verified independently here.

## Common false positives

- A WAF block on a raw payload read as "not vulnerable," when an encoded or case-varied form still reaches the interpreter unfiltered.
- A reflected parameter that echoes cleanly read as XSS, when the response's `Content-Type` or an enforced CSP prevents the browser from ever executing it.
- SSRF "confirmed" from a request erroring differently for internal versus external hosts, without an out-of-band callback or returned data proving the request landed.
- Host Header Injection dismissed because the login page ignores the header, when a password-reset or cache-key code path downstream still trusts it.
- A generic 500 on injection input treated as proof of a reachable interpreter, when it is really an unhandled type-cast exception with no query or command ever built.

## Evidence to capture

- The exact request and unmodified response for every case marked covered, including headers relevant to that case — CSP for XSS, `X-Forwarded-Host` for Host Header Injection.
- For SQL, LDAP, XPath, and Code Injection: the specific payload variant and the DBMS or interpreter identified, not just a bare "injectable."
- For SSRF: the callback or returned response proving the forged request reached its target, plus the target's classification — internal host, cloud metadata endpoint, or other.
- For Mass Assignment: the request/response pair showing the extra field accepted and the resulting privilege or state change.

Feeds [[Evidence-and-Reporting-for-Web-Findings]].

## Coverage gaps

No coverage gaps in this category — all twenty cases resolve to a vault target. WSTG-INPV-03 is a special case, not a gap: its v4.2 text is a retired merge stub (content folded into WSTG-CONF-06), so the row above routes to this vault's own verb-tampering material for citation continuity rather than to a translation of WSTG's own case text — see the callout under Scope.

## References

OWASP WSTG v4.2 §4.7 [Input Validation Testing](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/).

⁵ added in WSTG v5.0-dev; not present in stable v4.2. Source: [WSTG checklist, master branch](https://github.com/OWASP/wstg/blob/master/checklists/checklist.md).

## Related

- [[Injection/Readme|Injection Attacks]]
- [[Mini-Projects/Injection-Hunt-Project|Injection Hunt Project]]

## Navigation

Previous: [[WSTG-Session-Management]] · Up: [[Methodology/Readme|Methodology]] · Next: [[WSTG-Error-Handling]]
