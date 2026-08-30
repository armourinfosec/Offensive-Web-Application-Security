# WSTG Identity Management

Identity Management is the WSTG category that tests the governance layer beneath every login: what roles exist, how an account comes to exist, and whether the identifier that names it is itself predictable. It runs before Authentication because a tester needs to know what roles and account types are possible before testing whether any of them can be impersonated.

## Scope of this category

IDNT covers five checks: role definitions and their granularity, the self-service registration process, the account provisioning workflow, account enumeration and guessable identifiers, and username policy strength. The boundary with the category that follows is deliberate and worth stating plainly: **IDNT is about who can have an account and what roles exist — ATHN is about proving identity.** A role hierarchy that lets a "support" account see billing data is an IDNT finding regardless of how strong that account's password is; a password that is guessable for a legitimate username is ATHN's, once IDNT has established that the username itself is discoverable. IDNT stops at the account's existence and shape; it never submits a credential to prove who is behind it.

## Testing order

Start with WSTG-IDNT-01 (role definitions), because it is a design-level review — read documentation, admin panels, and API responses to build a role matrix — rather than an active probe, and every later case is easier to scope once the roles it can affect are named. Follow with WSTG-IDNT-02 (registration process) and WSTG-IDNT-03 (provisioning process): both ask whether a new account, self-service or administrator-created, ends up in a state consistent with the roles just catalogued — an open registration form that lets a user self-select "premium" or "admin" is exactly the kind of gap the role matrix predicts. Close with WSTG-IDNT-04 (account enumeration) and WSTG-IDNT-05 (username policy) as a pair: enumeration establishes whether the application leaks which usernames exist, and username policy determines how large or small that guessable space is to begin with, so testing enumeration first gives the policy review a concrete oracle to reason about rather than a hypothetical one.

## Test cases

| ID | Test | Where it's covered |
|----|------|--------------------|
| WSTG-IDNT-01 | Test Role Definitions | [[Access-Control-Testing/Access-Control-Vulnerabilities-in-Web-Applications\|Access Control Vulnerabilities in Web Applications]] — generous reading, see below |
| WSTG-IDNT-02 | Test User Registration Process | [[Authentication-Testing/User-Registration-Process-Testing\|User Registration Process Testing]] |
| WSTG-IDNT-03 | Test Account Provisioning Process | [[Authentication-Testing/Account-Provisioning-Process-Testing\|Account Provisioning Process Testing]] |
| WSTG-IDNT-04 | Testing for Account Enumeration and Guessable User Account | [[Authentication-Testing/Username-User-Email-Enumeration\|Username / User Email Enumeration]] |
| WSTG-IDNT-05 | Testing for Weak or Unenforced Username Policy | [[Authentication-Testing/Weak-Username-Policy\|Weak Username Policy]] |

Two of the five rows resolve honestly; three do not resolve at all. WSTG-IDNT-04 is a clean match — the target note is entirely about the account-enumeration oracle IDNT-04 asks for. WSTG-IDNT-01 is a generous reading: the target note's "build the role matrix first" step catalogues roles as an input to exploiting broken access control, not as a standalone governance question of whether the roles themselves are documented, mutually exclusive, and free of an undocumented "support" tier — the WSTG intent for this case is closer to a design review than the exploitation-driven treatment the target gives it.

## What "done" looks like

A documented role matrix — every role name, its intended privileges, and whether the application itself exposes that list anywhere a tester can read it. A verdict on registration and provisioning, even where the verdict is "not tested" rather than silence. Enumeration and username-policy findings tied to a concrete oracle: the exact response difference (status, body, timing) that confirms a username exists, and the policy rule (minimum length, character set, sequential IDs) that makes guessing that space tractable. A tester who cannot say which of the five IDs were actually exercised, versus assumed from the role matrix, is not done.

## Common false positives

- A role name appearing in a JavaScript bundle or API schema, read as a role that is actually reachable, when the server never issues it to any account.
- A registration form that visibly restricts role selection, taken as proof provisioning is safe, when the same role can still be set server-side through a parameter the UI never renders.
- Generic "no such user" text on a login form read as enumeration-safe, when a separate registration or password-reset endpoint on the same application leaks the same fact through a different message or timing.
- A username policy that looks weak (short, no complexity rule) treated as a finding on its own, when it carries no risk unless enumeration or brute-forcing can actually exploit the small guessable space.

## Evidence to capture

- The role matrix itself: role names, intended privileges, and the source (documentation, admin UI, API response) each entry came from.
- The exact registration and provisioning request/response pairs, where either was tested.
- The specific response difference — status code, body content, or timing — that confirms account enumeration, with both the positive and negative sample captured side by side.
- The username policy as observed (format, length, allowed characters) versus as documented, where documentation exists.

Feeds [[Evidence-and-Reporting-for-Web-Findings]].

## Coverage gaps

No coverage gaps in this category — all five cases resolve to a vault target, though WSTG-IDNT-01 does so on a generous reading noted above.

## References

OWASP WSTG v4.2 §4.3 [Identity Management Testing](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/03-Identity_Management_Testing/).

## Related

- [[Access-Control-Testing/Access-Control-Vulnerabilities-in-Web-Applications|Access Control Vulnerabilities in Web Applications]]
- [[Authentication-Testing/Username-User-Email-Enumeration|Username / User Email Enumeration]]

## Navigation

Previous: [[WSTG-Configuration-and-Deployment-Management]] · Up: [[Methodology/Readme|Methodology]] · Next: [[WSTG-Authentication-Testing]]
