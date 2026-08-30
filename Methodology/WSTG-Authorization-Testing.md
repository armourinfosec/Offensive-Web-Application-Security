# WSTG Authorization Testing

Authorization Testing is the WSTG category that asks the question Authentication deliberately leaves open — not *are you who you say you are*, but *may you do this*. It covers schema bypass, privilege escalation, insecure direct object references, path-resolution flaws that expose files outside the intended scope, and — new in WSTG v5.0-dev — weaknesses in delegated OAuth authorization.

## Scope of this category

ATHZ covers five checks: directory traversal and file inclusion, authorization-schema bypass, privilege escalation, insecure direct object references, and OAuth weaknesses. It assumes IDNT's role matrix and ATHN's proof of identity are already established, and tests only what a proven identity is permitted to reach. **A boundary mismatch is worth stating rather than hiding:** WSTG-ATHZ-01 (directory traversal / file include) routes to `File-Handling/`, not `Access-Control-Testing/` — the vulnerability is a path-resolution flaw rather than an authorization-logic flaw, even though WSTG groups it here because its usual outcome is unauthorized file access. The other four cases route into `Access-Control-Testing/` as expected.

## Testing order

Start with WSTG-ATHZ-02 (bypassing the authorization schema), the broadest question — are authorization decisions enforced consistently at all — and it mirrors the role-matrix groundwork IDNT-01 already did. WSTG-ATHZ-04 (insecure direct object references) follows: once the schema's general shape is known, IDOR is usually the highest-volume, lowest-effort class to sweep, since it only requires swapping an identifier within a tier you already have access to. WSTG-ATHZ-03 (privilege escalation) comes next and builds on both — many escalation paths are an IDOR against a resource that happens to carry a role field, so testing it after IDOR gives it a head start. WSTG-ATHZ-01 (directory traversal / file include) tests a different mechanism entirely — path normalisation, not authorization logic — and runs after the schema and IDOR passes because exploiting it for unauthorized data access needs the entry-point inventory this module has been building since Information Gathering. WSTG-ATHZ-05⁵ (OAuth weaknesses) closes the category: it is usually the most operationally complex case here, since it requires understanding the relationship between the application and an external identity provider before a redirect or token flaw can be reasoned about at all.

## Test cases

| ID | Test | Where it's covered |
|----|------|--------------------|
| WSTG-ATHZ-01 | Testing Directory Traversal File Include | [[File-Handling/File-Inclusion-Vulnerability/Local-File-Inclusion(LFI)\|Local File Inclusion (LFI)]] |
| WSTG-ATHZ-02 | Testing for Bypassing Authorization Schema | [[Access-Control-Testing/URL-based-access-control-can-be-circumvented\|URL-based access control can be circumvented]] — generous reading, see below |
| WSTG-ATHZ-03 | Testing for Privilege Escalation | [[Access-Control-Testing/Referer-based-access-control\|Referer-based access control]] — generous reading, see below |
| WSTG-ATHZ-04 | Testing for Insecure Direct Object References | [[Access-Control-Testing/Insecure-Direct-Object-References(IDOR)\|Insecure Direct Object References (IDOR)]] |
| WSTG-ATHZ-05⁵ | Testing for OAuth Weaknesses | [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/OAuth-SAML-and-SSO-Attacks\|OAuth SAML and SSO Attacks]] — hub note, see below |

Three rows deserve a closer look, though all three are honest matches rather than weak ones. WSTG-ATHZ-02 lands on one member of a trio of "checks that exist but rest on the wrong input" labs (method-based, URL-based, and Referer-based access control) — a generous reading, since the WSTG case is the general schema-bypass question and the target demonstrates one specific technique, trusting a proxy header. WSTG-ATHZ-03 (privilege escalation — a broad case covering both vertical and horizontal escalation through any mechanism) resolves to that same Referer-based access control note, which demonstrates one specific technique rather than the full breadth of escalation paths the WSTG case contemplates; a generous reading for the same reason as ATHZ-02 above. WSTG-ATHZ-05⁵ resolves to the OAuth/SAML/SSO family's index note rather than a sibling exploitation note; that note is genuinely a hub by its own description, but carries a substantial primer and course-boundary map directly relevant to grading OAuth weaknesses, so the mapping is defensible even though the deepest exploitation detail lives in the notes it indexes.

## What "done" looks like

A schema-bypass verdict covering every enforcement point found (proxy headers, HTTP methods, Referer checks), not only the one demonstrated. An IDOR sweep across every parameter that carries an identifier — path, query, and body — with both a "read" and, where authorised, a "write" attempt recorded. A privilege-escalation finding traced to the specific request that performed the privileged action, with the resulting state change verified rather than assumed from a `200` response. A directory-traversal or file-include finding backed by the actual file content returned, not merely a path that "looked" traversable. An OAuth finding tied to one of the RFC 9700 failure classes — redirect-URI validation, CSRF/state binding, or authorization-code injection where PKCE is absent — rather than a vague "OAuth is misconfigured."

## Common false positives

- A `403` on a direct-object-reference guess read as "protected," when the same object is reachable through a different parameter or endpoint the application also exposes.
- A traversal payload that returns a generic error page mistaken for a blocked attempt, when the underlying `open()` call actually succeeded and the error is unrelated.
- A role-check bypass confirmed on a `GET` request but never retested on the `POST`, `PUT`, or `DELETE` variants of the same action, which frequently enforce authorization differently.
- An OAuth `redirect_uri` accepting a subdomain wildcard treated as a finding on its own, without confirming an attacker actually controls a page on that subdomain.
- A privilege-escalation attempt that returns `200` with no visible error, read as success without confirming the underlying record or permission actually changed.

## Evidence to capture

- The full request/response pair for every schema-bypass, IDOR, and escalation attempt, including the identifier or header manipulated.
- The file path and returned content for every confirmed traversal or file-include finding.
- The role or permission state before and after a privilege-escalation attempt, not just the request that triggered it.
- The authorization-code or token exchange, redacted appropriately, for any confirmed OAuth finding, plus the scope or written authorisation covering the identity provider involved.

Feeds [[Evidence-and-Reporting-for-Web-Findings]].

## Coverage gaps

No coverage gaps in this category — every one of the five cases resolves to a vault target, though two do so on generous readings and one on a hub note, as noted above.

## References

OWASP WSTG v4.2 §4.5 [Authorization Testing](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/05-Authorization_Testing/).

⁵ added in WSTG v5.0-dev; not present in stable v4.2. Source: [WSTG checklist, master branch](https://github.com/OWASP/wstg/blob/master/checklists/checklist.md).

## Related

- [[Access-Control-Testing/Insecure-Direct-Object-References(IDOR)|Insecure Direct Object References (IDOR)]]
- [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/OAuth-SAML-and-SSO-Attacks|OAuth SAML and SSO Attacks]]

## Navigation

Previous: [[WSTG-Authentication-Testing]] · Up: [[Methodology/Readme|Methodology]] · Next: [[WSTG-Session-Management]]
